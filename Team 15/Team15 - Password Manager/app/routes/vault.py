from __future__ import annotations

import re

from flask import Blueprint, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for

from app import unlocked_required
from app.models.backup import enqueue_backup_job, list_backups_for_user
from app.models.credential import (
    create_credential,
    delete_credential,
    get_credential_for_user,
    list_credentials_for_user,
    update_credential,
)
from app.models.user import get_vault_key_row
from app.routes.common import wants_json
from app.services.automatic_backup_service import schedule_backup
from app.services.encryption_service import (
    decrypt_record,
    encrypt_record,
    get_key,
)
from app.services.password_service import generate_password
from database.db import transaction

vault_bp = Blueprint("vault", __name__)

MAX_NAME_LEN = 100
MAX_USERNAME_LEN = 254
MAX_PASSWORD_LEN = 128


def _failure(message: str, status: int):
    if wants_json():
        return jsonify({"ok": False, "error": message}), status
    flash(message, "danger")
    return redirect(url_for("vault.vault_view")), status


def _success(message: str, status: int = 200, **payload):
    if wants_json():
        return jsonify({"ok": True, "message": message, **payload}), status
    flash(message, "success")
    return redirect(url_for("vault.vault_view"))


def _validate_credential_fields(name: str, username: str, password: str) -> str | None:
    if not name or len(name) > MAX_NAME_LEN:
        return f"Credential name must be between 1 and {MAX_NAME_LEN} characters."
    if not username or len(username) > MAX_USERNAME_LEN:
        return f"Username must be between 1 and {MAX_USERNAME_LEN} characters."
    if not password or len(password) > MAX_PASSWORD_LEN:
        return f"Password must be between 1 and {MAX_PASSWORD_LEN} characters."
    return None


def _is_weak_password(password: str) -> bool:
    strength_checks = (
        len(password) >= 12,
        re.search(r"[A-Z]", password) is not None,
        re.search(r"[a-z]", password) is not None,
        re.search(r"[0-9]", password) is not None,
        re.search(r"[^A-Za-z0-9]", password) is not None,
    )
    return sum(strength_checks) < 4


@vault_bp.route("/dashboard")
@unlocked_required
def dashboard():
    user_id = g.current_user["user_id"]
    credentials = list_credentials_for_user(user_id)
    backups = list_backups_for_user(user_id)
    return render_template(
        "dashboard.html",
        user=g.current_user,
        credential_count=len(credentials),
        backup_count=len(backups),
        backups=backups,
    )


@vault_bp.route("/vault")
@unlocked_required
def vault_view():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))
    rows = list_credentials_for_user(user_id)

    items = []
    for row in rows:
        record = decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
        items.append(
            {
                "credential_id": row["credential_id"],
                "name": record["name"],
                "username": record["username"],
                "password_masked": "••••••••••••",
                "updated_at": row["updated_at"],
            }
        )

    return render_template("vault.html", user=g.current_user, credentials=items)


@vault_bp.route("/vault/credentials", methods=["POST"])
@unlocked_required
def create():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    name = (request.form.get("name") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    err = _validate_credential_fields(name, username, password)
    if err:
        return _failure(err, 400)

    vk_row = get_vault_key_row(user_id)
    if vk_row is None:
        return _failure("Vault key metadata is unavailable.", 500)
    encrypted_record, nonce = encrypt_record(
        {
            "name": name,
            "username": username,
            "password": password,
            "url": (request.form.get("url") or "").strip(),
            "notes": request.form.get("notes") or "",
        },
        vault_key,
    )
    with transaction() as db:
        credential_id = create_credential(
            user_id, vk_row["key_id"], encrypted_record, nonce, db=db
        )
        generation = enqueue_backup_job(user_id, db=db)
    schedule_backup(
        current_app._get_current_object(),
        user_id,
        generation,
        vault_key,
        session.get("sid"),
    )
    return _success(
        "Credential saved securely.",
        201,
        credential_id=credential_id,
        backup_status="pending",
    )


@vault_bp.route("/vault/credentials/<int:credential_id>/edit", methods=["POST"])
@unlocked_required
def edit(credential_id: int):
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    existing = get_credential_for_user(credential_id, user_id)
    if existing is None:
        return _failure("Credential not found.", 404)

    name = (request.form.get("name") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    err = _validate_credential_fields(name, username, password)
    if err:
        return _failure(err, 400)

    encrypted_record, nonce = encrypt_record(
        {
            "name": name,
            "username": username,
            "password": password,
            "url": (request.form.get("url") or "").strip(),
            "notes": request.form.get("notes") or "",
        },
        vault_key,
    )
    with transaction() as db:
        updated = update_credential(
            credential_id, user_id, encrypted_record, nonce, db=db
        )
        if not updated:
            return _failure("Credential not found.", 404)
        generation = enqueue_backup_job(user_id, db=db)
    schedule_backup(
        current_app._get_current_object(),
        user_id,
        generation,
        vault_key,
        session.get("sid"),
    )
    return _success("Credential updated.", backup_status="pending")


@vault_bp.route("/vault/credentials/<int:credential_id>/delete", methods=["POST"])
@unlocked_required
def delete(credential_id: int):
    user_id = g.current_user["user_id"]
    with transaction() as db:
        deleted = delete_credential(credential_id, user_id, db=db)
        if not deleted:
            return _failure("Credential not found.", 404)
        generation = enqueue_backup_job(user_id, db=db)

    vault_key = get_key(session.get("sid"))
    if vault_key is not None:
        schedule_backup(
            current_app._get_current_object(),
            user_id,
            generation,
            vault_key,
            session.get("sid"),
        )
    return _success("Credential deleted.", backup_status="pending")


@vault_bp.route("/api/credentials", methods=["GET"])
@unlocked_required
def api_credentials():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))
    items = []
    for row in list_credentials_for_user(user_id):
        record = decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
        items.append(
            {
                "id": row["credential_id"],
                "name": record["name"],
                "username": record["username"],
                "url": record.get("url", ""),
                "notes": record.get("notes", ""),
                "updated_at": row["updated_at"].isoformat(),
            }
        )
    return jsonify({"ok": True, "credentials": items})


@vault_bp.route("/api/security-report", methods=["GET"])
@unlocked_required
def security_report():
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))
    credentials = [
        decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
        for row in list_credentials_for_user(user_id)
    ]
    password_counts: dict[str, int] = {}
    for credential in credentials:
        password = credential["password"]
        password_counts[password] = password_counts.get(password, 0) + 1

    weak_indices = {
        index
        for index, credential in enumerate(credentials)
        if _is_weak_password(credential["password"])
    }
    reused_indices = {
        index
        for index, credential in enumerate(credentials)
        if password_counts[credential["password"]] > 1
    }
    affected_indices = weak_indices | reused_indices
    total = len(credentials)

    return jsonify(
        {
            "ok": True,
            "score": round((total - len(affected_indices)) / total * 100) if total else None,
            "total": total,
            "weak_count": len(weak_indices),
            "reused_count": len(reused_indices),
            "weak": sorted(
                credentials[index]["name"] for index in sorted(weak_indices)
            ),
            "reused": sorted(
                credentials[index]["name"] for index in sorted(reused_indices)
            ),
        }
    )


@vault_bp.route("/vault/credentials/<int:credential_id>/reveal", methods=["GET"])
@unlocked_required
def reveal(credential_id: int):
    user_id = g.current_user["user_id"]
    vault_key = get_key(session.get("sid"))

    row = get_credential_for_user(credential_id, user_id)
    if row is None:
        return jsonify({"ok": False, "error": "Credential not found."}), 404

    record = decrypt_record(row["encrypted_record"], row["nonce"], vault_key)
    return jsonify({"ok": True, "password": record["password"], "credential": record})


@vault_bp.route("/vault/generate-password", methods=["POST"])
@unlocked_required
def generate_pw():
    data = request.get_json(silent=True) or request.form
    try:
        length = int(data.get("length", 16))
        use_upper = str(data.get("use_upper", "true")).lower() in ("true", "1", "on", "yes")
        use_lower = str(data.get("use_lower", "true")).lower() in ("true", "1", "on", "yes")
        use_digits = str(data.get("use_digits", "true")).lower() in ("true", "1", "on", "yes")
        use_special = str(data.get("use_special", "true")).lower() in ("true", "1", "on", "yes")
        pw = generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_special=use_special,
        )
        return jsonify({"password": pw})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
