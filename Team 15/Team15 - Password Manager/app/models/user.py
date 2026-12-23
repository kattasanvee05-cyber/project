from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg

from database.db import get_db

_LOCKOUT_LOCK = threading.Lock()
_LOCKOUTS: dict[str, tuple[int, datetime | None]] = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write(conn: psycopg.Connection, db: psycopg.Connection | None) -> None:
    if db is None:
        conn.commit()


def get_user_by_username(username: str, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT user_id, username, password_hash FROM users WHERE username = %s",
        (username.lower(),),
    ).fetchone()


def get_user_by_id(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT user_id, username, password_hash FROM users WHERE user_id = %s",
        (user_id,),
    ).fetchone()


def create_user_with_vault_key(
    username: str,
    password_hash: str,
    wrapped_vault_key: bytes,
    wrap_nonce: bytes,
    kdf_salt: bytes,
    kdf_params: str,
    db: psycopg.Connection | None = None,
) -> int:
    conn = db or get_db()
    with conn.transaction():
        row = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) RETURNING user_id",
            (username.lower(), password_hash),
        ).fetchone()
        user_id = int(row["user_id"])
        conn.execute(
            """
            INSERT INTO vault_keys
                (user_id, wrapped_vault_key, wrap_nonce, kdf_salt, kdf_params)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (user_id, wrapped_vault_key, wrap_nonce, kdf_salt, kdf_params),
        )
    _write(conn, db)
    return user_id


def get_vault_key_row(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM vault_keys WHERE user_id = %s",
        (user_id,),
    ).fetchone()


def get_vault_key(user_id: int, db: psycopg.Connection | None = None):
    return get_vault_key_row(user_id, db)


def is_user_locked_out(user: Any, username: str | None = None) -> bool:
    key = f"user:{user['user_id']}" if user is not None and "user_id" in user else f"name:{(username or '').lower()}"
    with _LOCKOUT_LOCK:
        item = _LOCKOUTS.get(key)
        if item is None:
            return False
        attempts, lockout_until = item
        if lockout_until is not None and _now() >= lockout_until:
            _LOCKOUTS.pop(key, None)
            return False
        return lockout_until is not None and _now() < lockout_until


def record_failed_attempt(
    user_id: int | None,
    max_attempts: int = MAX_LOGIN_ATTEMPTS,
    lockout_minutes: int = LOCKOUT_MINUTES,
    db: psycopg.Connection | None = None,
    *,
    username: str | None = None,
) -> None:
    key = f"user:{user_id}" if user_id is not None else f"name:{(username or '').lower()}"
    if key == "name:":
        return
    with _LOCKOUT_LOCK:
        attempts, _until = _LOCKOUTS.get(key, (0, None))
        attempts += 1
        until = _now() + timedelta(minutes=lockout_minutes) if attempts >= max_attempts else None
        _LOCKOUTS[key] = (attempts, until)


def reset_failed_attempts(
    user_id: int | None,
    db: psycopg.Connection | None = None,
    *,
    username: str | None = None,
) -> None:
    key = f"user:{user_id}" if user_id is not None else f"name:{(username or '').lower()}"
    with _LOCKOUT_LOCK:
        _LOCKOUTS.pop(key, None)


def create_session_record(
    session_id: str,
    user_id: int,
    vault_unlocked: bool = False,
    db: psycopg.Connection | None = None,
) -> None:
    conn = db or get_db()
    conn.execute(
        """
        INSERT INTO sessions (session_id, user_id, vault_unlocked)
        VALUES (%s, %s, %s)
        """,
        (session_id, user_id, vault_unlocked),
    )
    _write(conn, db)


def get_session_record(session_id: str, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM sessions WHERE session_id = %s",
        (session_id,),
    ).fetchone()


def get_authenticated_session(
    session_id: str, user_id: int, db: psycopg.Connection | None = None
):
    conn = db or get_db()
    return conn.execute(
        """
        SELECT s.session_id, s.user_id, s.vault_unlocked, s.last_activity_at,
               u.username, u.password_hash
        FROM sessions AS s
        JOIN users AS u ON u.user_id = s.user_id
        WHERE s.session_id = %s AND s.user_id = %s
        """,
        (session_id, user_id),
    ).fetchone()


def set_session_unlocked(
    session_id: str, unlocked: bool, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE sessions SET vault_unlocked = %s, last_activity_at = CURRENT_TIMESTAMP WHERE session_id = %s",
        (unlocked, session_id),
    )
    _write(conn, db)


def touch_session(session_id: str, user_id: int, db: psycopg.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        """
        UPDATE sessions SET last_activity_at = CURRENT_TIMESTAMP
        WHERE session_id = %s AND user_id = %s
        """,
        (session_id, user_id),
    )
    _write(conn, db)


def touch_session_activity(session_id: str, db: psycopg.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE sessions SET last_activity_at = CURRENT_TIMESTAMP WHERE session_id = %s",
        (session_id,),
    )
    _write(conn, db)


def delete_session_record(session_id: str, db: psycopg.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute("DELETE FROM sessions WHERE session_id = %s", (session_id,))
    _write(conn, db)


def delete_session(session_id: str, db: psycopg.Connection | None = None) -> None:
    delete_session_record(session_id, db)


def get_totp_record(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute("SELECT * FROM totp WHERE user_id = %s", (user_id,)).fetchone()


def upsert_totp_secret(
    user_id: int,
    secret_encrypted: bytes,
    secret_nonce: bytes,
    is_active: bool = False,
    db: psycopg.Connection | None = None,
) -> None:
    conn = db or get_db()
    conn.execute(
        """
        INSERT INTO totp (user_id, secret_encrypted, secret_nonce, is_active, last_used_step)
        VALUES (%s, %s, %s, %s, NULL)
        ON CONFLICT (user_id) DO UPDATE SET
            secret_encrypted = EXCLUDED.secret_encrypted,
            secret_nonce = EXCLUDED.secret_nonce,
            is_active = EXCLUDED.is_active,
            last_used_step = NULL
        """,
        (user_id, secret_encrypted, secret_nonce, is_active),
    )
    _write(conn, db)


def activate_totp(
    user_id: int, last_used_step: int, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE totp SET is_active = TRUE, last_used_step = %s WHERE user_id = %s",
        (last_used_step, user_id),
    )
    _write(conn, db)


def deactivate_totp(user_id: int, db: psycopg.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute("DELETE FROM totp WHERE user_id = %s", (user_id,))
    _write(conn, db)


def update_totp_last_used_step(
    user_id: int, step: int, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE totp SET last_used_step = %s WHERE user_id = %s",
        (step, user_id),
    )
    _write(conn, db)


def replace_recovery_codes(
    user_id: int, code_hashes: list[str], db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    with conn.transaction():
        conn.execute("DELETE FROM recovery_codes WHERE user_id = %s", (user_id,))
        if code_hashes:
            with conn.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)",
                    [(user_id, code_hash) for code_hash in code_hashes],
                )
    _write(conn, db)


def get_unused_recovery_codes(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM recovery_codes WHERE user_id = %s AND is_used = FALSE",
        (user_id,),
    ).fetchall()


def mark_recovery_code_used(code_id: int, db: psycopg.Connection | None = None) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE recovery_codes SET is_used = TRUE, used_at = CURRENT_TIMESTAMP WHERE code_id = %s",
        (code_id,),
    )
    _write(conn, db)


def update_user_username(
    user_id: int, username: str, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute("UPDATE users SET username = %s WHERE user_id = %s", (username, user_id))
    _write(conn, db)


def update_user_password(
    user_id: int, password_hash: str, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE users SET password_hash = %s WHERE user_id = %s",
        (password_hash, user_id),
    )
    _write(conn, db)


def update_vault_key_wrap(
    user_id: int,
    wrapped_vault_key: bytes,
    wrap_nonce: bytes,
    kdf_salt: bytes,
    kdf_params: str,
    db: psycopg.Connection | None = None,
) -> None:
    conn = db or get_db()
    conn.execute(
        """
        UPDATE vault_keys
        SET wrapped_vault_key = %s, wrap_nonce = %s, kdf_salt = %s, kdf_params = %s
        WHERE user_id = %s
        """,
        (wrapped_vault_key, wrap_nonce, kdf_salt, kdf_params, user_id),
    )
    _write(conn, db)
