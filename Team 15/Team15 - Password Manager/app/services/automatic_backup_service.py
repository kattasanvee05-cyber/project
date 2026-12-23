from __future__ import annotations

import hashlib
import logging
import secrets
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg
from flask import Flask

from app.models.backup import (
    create_backup_record,
    create_cloud_storage_for_user,
    fail_backup_job,
    get_backup_job_for_user,
    get_cloud_storage_for_user,
    requeue_failed_backup_job,
    set_backup_job_processing,
    set_backup_job_retry,
    set_backup_job_success,
    update_cloud_storage_folder,
)
from app.models.credential import list_credentials_for_user
from app.models.user import get_vault_key_row
from app.services.cloud_service import BACKUP_FORMAT_VERSION, CloudBackupError, build_vault_bundle
from app.services.tigris_service import TigrisError, is_tigris_configured, upload_backup
from database.db import get_db, transaction

_LOG = logging.getLogger(__name__)
_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vault-backup")
_STATE_LOCK = threading.Lock()
_SCHEDULED: set[tuple[int, int]] = set()
_RUNNING_USERS: set[int] = set()
_PENDING_JOBS: dict[int, tuple[Flask, int, bytes, str | None]] = {}
_USER_LOCKS: dict[int, threading.Lock] = {}
_REGISTERED_SESSIONS: set[str] = set()
_MAX_ATTEMPTS = 5


def _lock_for_user(user_id: int) -> threading.Lock:
    with _STATE_LOCK:
        return _USER_LOCKS.setdefault(user_id, threading.Lock())


def _status_is_due(job: dict[str, Any]) -> bool:
    retry_at = job.get("next_retry_at")
    if retry_at is None:
        return True
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    if job["status"] == "processing":
        updated_at = job["updated_at"]
        if updated_at.tzinfo is None:
            updated_at = updated_at.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - updated_at > timedelta(minutes=2)
    return datetime.now(timezone.utc) >= retry_at


def _submit(
    app: Flask,
    user_id: int,
    generation: int,
    vault_key: bytes,
    session_id: str | None,
) -> Future | None:
    if not isinstance(app, Flask):
        app = app._get_current_object()
    key = (user_id, generation)
    with _STATE_LOCK:
        if user_id in _RUNNING_USERS:
            if key not in _SCHEDULED:
                _PENDING_JOBS[user_id] = (app, generation, bytes(vault_key), session_id)
            return None
        _RUNNING_USERS.add(user_id)
        _SCHEDULED.add(key)
    try:
        future = _EXECUTOR.submit(_run_backup_job, app, user_id, generation, bytes(vault_key))

        def capture_failure(completed: Future) -> None:
            error = completed.exception()
            if error is not None:
                failure_name = type(error).__name__
                _LOG.error(
                    "Automatic backup task failed for user_id=%s (%s).",
                    user_id,
                    failure_name,
                )
                try:
                    with app.app_context():
                        fail_backup_job(
                            user_id,
                            generation,
                            "Automatic backup processing failed.",
                        )
                except (psycopg.Error, RuntimeError) as status_error:
                    _LOG.error(
                        "Could not persist automatic backup failure for user_id=%s (%s).",
                        user_id,
                        type(status_error).__name__,
                    )

        future.add_done_callback(capture_failure)
        return future
    except RuntimeError:
        with _STATE_LOCK:
            _SCHEDULED.discard(key)
            _RUNNING_USERS.discard(user_id)
            pending = _PENDING_JOBS.pop(user_id, None)
        app.logger.error("Unable to schedule the automatic backup for user_id=%s.", user_id)
        if pending:
            _submit(app, user_id, pending[1], pending[2], pending[3])
        return None


def schedule_backup(
    app: Flask,
    user_id: int,
    generation: int,
    vault_key: bytes,
    session_id: str | None = None,
) -> None:
    _submit(app, user_id, generation, vault_key, session_id)


def register_backup_session(
    app: Flask,
    user_id: int,
    vault_key: bytes,
    session_id: str | None,
) -> tuple[bool, dict[str, Any] | None]:
    if not session_id:
        return False, None
    if not isinstance(app, Flask):
        app = app._get_current_object()
    with _STATE_LOCK:
        if session_id in _REGISTERED_SESSIONS:
            return False, None
        _REGISTERED_SESSIONS.add(session_id)

    try:
        with app.app_context():
            job = get_backup_job_for_user(user_id)
            if job is None:
                return True, None
            generation = int(job["generation"])
            if job["status"] == "failed":
                if is_tigris_configured() and requeue_failed_backup_job(user_id, generation):
                    job = dict(job)
                    job["status"] = "pending"
                    job["attempts"] = 0
                    job["last_error"] = None
                    schedule_backup(app, user_id, generation, vault_key, session_id)
                return True, job
            if job["status"] == "pending":
                schedule_backup(app, user_id, generation, vault_key, session_id)
                return True, job
            if job["status"] == "processing" and _status_is_due(job):
                schedule_backup(app, user_id, generation, vault_key, session_id)
            return True, job
    except Exception:
        with _STATE_LOCK:
            _REGISTERED_SESSIONS.discard(session_id)
        raise


def forget_active_key(session_id: str | None) -> None:
    if not session_id:
        return
    with _STATE_LOCK:
        _REGISTERED_SESSIONS.discard(session_id)


def _ensure_storage(user_id: int) -> tuple[int, str]:
    storage = get_cloud_storage_for_user(user_id)
    if storage is None:
        prefix = f"users/{user_id}/{secrets.token_hex(16)}/"
        storage_id = create_cloud_storage_for_user(user_id, prefix)
        storage = get_cloud_storage_for_user(user_id)
        if storage is None:
            raise RuntimeError(f"Tigris metadata was not created for user_id={user_id}.")
        return storage_id, storage["folder_path"]

    folder_path = storage["folder_path"]
    if storage["provider"] != "Tigris" or not folder_path.startswith(f"users/{user_id}/"):
        folder_path = f"users/{user_id}/{secrets.token_hex(16)}/"
        update_cloud_storage_folder(int(storage["storage_id"]), folder_path)
    return int(storage["storage_id"]), folder_path


def _run_backup_job(app: Flask, user_id: int, generation: int, vault_key: bytes) -> None:
    key = (user_id, generation)
    try:
        with _lock_for_user(user_id):
            with app.app_context():
                for attempt in range(1, _MAX_ATTEMPTS + 1):
                    if not set_backup_job_processing(user_id, generation):
                        if attempt == 1:
                            job = get_backup_job_for_user(user_id)
                            if (
                                job
                                and int(job["generation"]) == generation
                                and job["status"] == "pending"
                            ):
                                retry_at = job["next_retry_at"]
                                if retry_at.tzinfo is None:
                                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                                wait_seconds = (
                                    retry_at - datetime.now(timezone.utc)
                                ).total_seconds()
                                if wait_seconds > 0:
                                    time.sleep(min(wait_seconds, 30))
                                    continue
                        return

                    try:
                        if not is_tigris_configured():
                            fail_backup_job(
                                user_id,
                                generation,
                                "Tigris storage is not configured.",
                            )
                            return
                        key_row = get_vault_key_row(user_id)
                        if key_row is None:
                            raise CloudBackupError("Vault key metadata is unavailable.")
                        credential_rows = list_credentials_for_user(user_id)
                        bundle, _inner_checksum = build_vault_bundle(
                            dict(key_row),
                            [dict(row) for row in credential_rows],
                            vault_key,
                        )
                        storage_id, folder_path = _ensure_storage(user_id)
                        filename = f"vault-{generation}.vault"
                        remote_path = f"{folder_path}{filename}"
                        upload_backup(remote_path, bundle)

                        with transaction() as conn:
                            if not set_backup_job_success(
                                user_id, generation, db=conn
                            ):
                                return
                            create_backup_record(
                                user_id=user_id,
                                storage_id=storage_id,
                                remote_path=remote_path,
                                file_name=filename,
                                format_version=BACKUP_FORMAT_VERSION,
                                checksum_sha256=hashlib.sha256(bundle).hexdigest(),
                                size_bytes=len(bundle),
                                db=conn,
                            )
                        return
                    except (TigrisError, CloudBackupError, psycopg.Error, ValueError, TypeError, RuntimeError) as exc:
                        retry_at = datetime.now(timezone.utc) + timedelta(
                            seconds=min(2 ** (attempt - 1), 30)
                        )
                        safe_error = str(exc) if isinstance(exc, (TigrisError, CloudBackupError)) else "Backup processing failed."
                        set_backup_job_retry(
                            user_id,
                            generation,
                            attempt,
                            retry_at,
                            safe_error,
                            max_attempts=_MAX_ATTEMPTS,
                        )
                        if attempt < _MAX_ATTEMPTS:
                            time.sleep(min(2 ** (attempt - 1), 30))
    finally:
        with _STATE_LOCK:
            _SCHEDULED.discard(key)
            _RUNNING_USERS.discard(user_id)
            pending = _PENDING_JOBS.pop(user_id, None)
        if pending:
            _submit(pending[0], user_id, pending[1], pending[2], pending[3])


def wait_for_backup(app: Flask, user_id: int, generation: int, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    last_status = "missing"
    while time.monotonic() < deadline:
        with app.app_context():
            job = get_backup_job_for_user(user_id)
            if job is None or int(job["generation"]) != generation:
                return
            last_status = job["status"]
            if job["status"] in {"successful", "failed"}:
                return
        time.sleep(0.25)
    raise TimeoutError(f"Automatic backup timed out with status {last_status}.")


