from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable

from flask import current_app, g, jsonify, redirect, request, session
from psycopg import Connection

from app.models.user import delete_session, get_authenticated_session, touch_session
from app.services.encryption_service import discard_key, discard_pending_key, get_key
from database.db import get_db

SESSION_ACTIVITY_WRITE_INTERVAL = timedelta(seconds=15)


def _wants_json() -> bool:
    return request.is_json or request.path.startswith("/api/") or request.headers.get(
        "X-Requested-With"
    ) == "XMLHttpRequest"


def _auth_error(message: str, status: int = 401):
    if _wants_json():
        return jsonify({"ok": False, "error": message}), status
    destination = "/totp/verify_2fa.html" if session.get("pending_2fa") else "/login.html"
    return redirect(destination)


def _expire_session(connection: Connection, session_id: str) -> None:
    delete_session(session_id, connection)
    connection.commit()
    discard_key(session_id)
    discard_pending_key(session_id)
    from app.services.automatic_backup_service import forget_active_key

    forget_active_key(session_id)
    session.clear()


def current_user(*, require_unlocked: bool = False) -> dict[str, Any] | None:
    user_id = session.get("user_id")
    session_id = session.get("sid")
    if not isinstance(user_id, int) or not isinstance(session_id, str):
        return None

    conn = get_db()
    auth_row = get_authenticated_session(session_id, user_id, conn)
    if not auth_row:
        session.clear()
        return None

    timeout_minutes = session.get("vault_timeout_minutes", 5)
    if not isinstance(timeout_minutes, int) or not 1 <= timeout_minutes <= 30:
        timeout_minutes = 5
    last_activity = auth_row["last_activity_at"]
    if last_activity.tzinfo is None:
        last_activity = last_activity.replace(tzinfo=timezone.utc)
    elapsed = datetime.now(timezone.utc) - last_activity
    if elapsed.total_seconds() > timeout_minutes * 60:
        _expire_session(conn, session_id)
        return None

    if require_unlocked:
        if not auth_row["vault_unlocked"] or get_key(session_id) is None:
            if auth_row["vault_unlocked"]:
                _expire_session(conn, session_id)
            return None

    if elapsed >= SESSION_ACTIVITY_WRITE_INTERVAL:
        touch_session(session_id, user_id, conn)
    conn.commit()
    return {
        "user_id": auth_row["user_id"],
        "username": auth_row["username"],
        "password_hash": auth_row["password_hash"],
    }


def login_required(*, vault_unlocked: bool = False) -> Callable:
    def decorate(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user(require_unlocked=vault_unlocked)
            if user is None:
                status = 423 if vault_unlocked and session.get("pending_2fa") else 401
                return _auth_error("Authentication required.", status)
            g.current_user = user
            if vault_unlocked:
                vault_key = get_key(session.get("sid"))
                if vault_key is not None:
                    from app.services.automatic_backup_service import register_backup_session

                    checked, backup_job = register_backup_session(
                        current_app,
                        user["user_id"],
                        vault_key,
                        session.get("sid"),
                    )
                    g.backup_job_checked = checked
                    g.backup_job = backup_job
            return view(*args, **kwargs)

        return wrapped

    return decorate


def json_or_redirect_error(message: str, status: int):
    if _wants_json():
        return jsonify({"ok": False, "error": message}), status
    return redirect(request.referrer or "/")
