from __future__ import annotations

from datetime import datetime, timezone

import psycopg

from database.db import get_db


def _write(conn: psycopg.Connection, db: psycopg.Connection | None) -> None:
    if db is None:
        conn.commit()


def get_cloud_storage_for_user(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        "SELECT * FROM cloud_storage WHERE user_id = %s",
        (user_id,),
    ).fetchone()


def create_cloud_storage_for_user(
    user_id: int, folder_path: str, db: psycopg.Connection | None = None
) -> int:
    conn = db or get_db()
    row = conn.execute(
        """
        INSERT INTO cloud_storage (user_id, provider, folder_path)
        VALUES (%s, 'Tigris', %s)
        ON CONFLICT (user_id) DO UPDATE SET
            provider = 'Tigris',
            folder_path = CASE
                WHEN cloud_storage.provider = 'Tigris' THEN cloud_storage.folder_path
                ELSE EXCLUDED.folder_path
            END
        RETURNING storage_id
        """,
        (user_id, folder_path),
    ).fetchone()
    _write(conn, db)
    return int(row["storage_id"])


def update_cloud_storage_folder(
    storage_id: int, folder_path: str, db: psycopg.Connection | None = None
) -> None:
    conn = db or get_db()
    conn.execute(
        "UPDATE cloud_storage SET folder_path = %s, provider = 'Tigris' WHERE storage_id = %s",
        (folder_path, storage_id),
    )
    _write(conn, db)


def create_backup_record(
    user_id: int,
    storage_id: int,
    remote_path: str,
    file_name: str,
    format_version: int,
    checksum_sha256: str,
    size_bytes: int,
    db: psycopg.Connection | None = None,
) -> int:
    conn = db or get_db()
    row = conn.execute(
        """
        INSERT INTO backups (
            user_id, storage_id, remote_path, file_name, format_version,
            checksum_sha256, size_bytes, created_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING backup_id
        """,
        (
            user_id,
            storage_id,
            remote_path,
            file_name,
            format_version,
            checksum_sha256,
            size_bytes,
            datetime.now(timezone.utc),
        ),
    ).fetchone()
    _write(conn, db)
    return int(row["backup_id"])


def list_backups_for_user(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        """
        SELECT b.backup_id, b.user_id, b.storage_id, b.remote_path, b.file_name,
               b.format_version, b.checksum_sha256, b.size_bytes, b.created_at,
               cs.folder_path
        FROM backups b
        JOIN cloud_storage cs ON cs.storage_id = b.storage_id
        WHERE b.user_id = %s AND cs.provider = 'Tigris'
        ORDER BY b.backup_id DESC
        """,
        (user_id,),
    ).fetchall()


def get_backup_for_user(
    backup_id: int, user_id: int, db: psycopg.Connection | None = None
):
    conn = db or get_db()
    return conn.execute(
        """
        SELECT b.backup_id, b.user_id, b.storage_id, b.remote_path, b.file_name,
               b.format_version, b.checksum_sha256, b.size_bytes, b.created_at,
               cs.folder_path
        FROM backups b
        JOIN cloud_storage cs ON cs.storage_id = b.storage_id
        WHERE b.backup_id = %s AND b.user_id = %s AND cs.provider = 'Tigris'
        """,
        (backup_id, user_id),
    ).fetchone()


def enqueue_backup_job(user_id: int, db: psycopg.Connection | None = None) -> int:
    conn = db or get_db()
    row = conn.execute(
        """
        INSERT INTO backup_jobs
            (user_id, generation, status, attempts, next_retry_at, last_error, updated_at)
        VALUES (%s, 1, 'pending', 0, CURRENT_TIMESTAMP, NULL, CURRENT_TIMESTAMP)
        ON CONFLICT (user_id) DO UPDATE SET
            generation = backup_jobs.generation + 1,
            status = 'pending',
            attempts = 0,
            next_retry_at = CURRENT_TIMESTAMP,
            last_error = NULL,
            updated_at = CURRENT_TIMESTAMP
        RETURNING generation
        """,
        (user_id,),
    ).fetchone()
    _write(conn, db)
    return int(row["generation"])


def get_backup_job_for_user(user_id: int, db: psycopg.Connection | None = None):
    conn = db or get_db()
    return conn.execute(
        """
        SELECT user_id, generation, status, attempts, next_retry_at,
               last_success_at, last_error, updated_at
        FROM backup_jobs
        WHERE user_id = %s
        """,
        (user_id,),
    ).fetchone()


def requeue_failed_backup_job(user_id: int, generation: int) -> bool:
    conn = get_db()
    cursor = conn.execute(
        """
        UPDATE backup_jobs
        SET status = 'pending', attempts = 0, next_retry_at = CURRENT_TIMESTAMP,
            last_error = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE user_id = %s AND generation = %s AND status = 'failed'
        RETURNING generation
        """,
        (user_id, generation),
    )
    conn.commit()
    return cursor.rowcount > 0


def set_backup_job_processing(user_id: int, generation: int) -> bool:
    conn = get_db()
    cursor = conn.execute(
        """
        UPDATE backup_jobs
        SET status = 'processing', updated_at = CURRENT_TIMESTAMP
        WHERE user_id = %s AND generation = %s
          AND (
              (status = 'pending' AND next_retry_at <= CURRENT_TIMESTAMP)
              OR (
                  status = 'processing'
                  AND updated_at <= CURRENT_TIMESTAMP - INTERVAL '2 minutes'
              )
          )
        RETURNING generation
        """,
        (user_id, generation),
    )
    conn.commit()
    return cursor.rowcount > 0


def set_backup_job_retry(
    user_id: int,
    generation: int,
    attempts: int,
    retry_at: datetime,
    error: str,
    max_attempts: int = 5,
) -> None:
    conn = get_db()
    status = "pending" if attempts < max_attempts else "failed"
    conn.execute(
        """
        UPDATE backup_jobs
        SET status = %s, attempts = %s, next_retry_at = %s,
            last_error = %s, updated_at = CURRENT_TIMESTAMP
        WHERE user_id = %s AND generation = %s AND status = 'processing'
        """,
        (status, attempts, retry_at, error[:300], user_id, generation),
    )
    conn.commit()


def set_backup_job_success(
    user_id: int, generation: int, db: psycopg.Connection | None = None
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        """
        UPDATE backup_jobs
        SET status = 'successful', attempts = 0, last_success_at = CURRENT_TIMESTAMP,
            last_error = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE user_id = %s AND generation = %s AND status = 'processing'
        """,
        (user_id, generation),
    )
    _write(conn, db)
    return cursor.rowcount > 0


def fail_backup_job(
    user_id: int,
    generation: int,
    error: str,
    *,
    db: psycopg.Connection | None = None,
) -> bool:
    conn = db or get_db()
    cursor = conn.execute(
        """
        UPDATE backup_jobs
        SET status = 'failed', attempts = 5, last_error = %s,
            next_retry_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
        WHERE user_id = %s AND generation = %s
          AND status IN ('pending', 'processing')
        RETURNING generation
        """,
        (error[:300], user_id, generation),
    )
    _write(conn, db)
    return cursor.rowcount > 0
