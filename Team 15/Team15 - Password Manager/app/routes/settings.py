from __future__ import annotations

import re
from flask import Blueprint, g, jsonify, session
from psycopg import errors

from app.models.user import (
    get_totp_record,
    get_vault_key,
    update_user_password,
    update_user_username,
    update_vault_key_wrap,
)
from app.routes.common import error_response, request_data, success_response
from app.security import login_required
from app.services.encryption_service import (
    derive_kek,
    generate_kdf_salt,
    get_default_kdf_params_json,
    get_key,
    hash_password,
    unwrap_vault_key,
    verify_password,
    wrap_vault_key,
)
from database.db import get_db, transaction


settings_bp = Blueprint("settings", __name__)
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.@+-]{3,254}$")


@settings_bp.get("/api/settings")
@login_required(vault_unlocked=True)
def settings_data():
    user_id = g.current_user["user_id"]
    totp_record = get_totp_record(user_id)
    return jsonify(
        {
            "ok": True,
            "username": g.current_user["username"],
            "totp_enabled": bool(totp_record and totp_record["is_active"]),
            "vault_timeout_minutes": session.get("vault_timeout_minutes", 5),
        }
    )


@settings_bp.post("/settings/profile")
@login_required(vault_unlocked=True)
def update_profile():
    data = request_data()
    username = data.get("username", "")
    if not isinstance(username, str):
        return error_response("Enter a valid username.")
    username = username.strip()
    if not _USERNAME_PATTERN.fullmatch(username):
        return error_response("Username must be 3-254 letters, numbers, or . _ @ + -.")
    conn = get_db()
    try:
        with transaction() as db:
            update_user_username(g.current_user["user_id"], username.lower(), db)
    except errors.UniqueViolation:
        return error_response("That username is already in use.", 409)
    return success_response(
        {"message": "Username updated.", "username": username.lower()}
    )


@settings_bp.post("/settings/password")
@login_required(vault_unlocked=True)
def change_master_password():
    data = request_data()
    current_password = data.get("current_password")
    new_password = data.get("new_password")
    confirmation = data.get("confirm_password")
    if not all(isinstance(value, str) for value in (current_password, new_password, confirmation)):
        return error_response("Enter your current and new master passwords.")
    if not 12 <= len(new_password) <= 128:
        return error_response("New master password must be between 12 and 128 characters.")
    if new_password != confirmation:
        return error_response("New passwords do not match.")

    user_id = g.current_user["user_id"]
    key_record = get_vault_key(user_id)
    vault_key = get_key(session.get("sid"))
    if key_record is None or vault_key is None:
        return error_response("Unlock your vault before changing the master password.", 423)
    conn = get_db()
    conn.commit()
    if not verify_password(current_password, g.current_user["password_hash"]):
        return error_response("Current master password is incorrect.", 401)

    salt = generate_kdf_salt()
    params = get_default_kdf_params_json()
    kek = derive_kek(new_password, salt, params)
    wrapped_key, wrap_nonce = wrap_vault_key(vault_key, kek)
    new_password_hash = hash_password(new_password)
    with transaction() as db:
        update_user_password(user_id, new_password_hash, db)
        update_vault_key_wrap(user_id, wrapped_key, wrap_nonce, salt, params, db)
    return success_response({"message": "Master password updated."})


@settings_bp.post("/settings/timeout")
@login_required(vault_unlocked=True)
def update_timeout():
    data = request_data()
    try:
        timeout = int(data.get("timeout_minutes", 5))
    except (TypeError, ValueError):
        return error_response("Choose a valid vault timeout.")
    if timeout not in {1, 5, 10, 15, 30}:
        return error_response("Choose a timeout of 1, 5, 10, 15, or 30 minutes.")
    session["vault_timeout_minutes"] = timeout
    return success_response(
        {"message": "Vault timeout updated.", "vault_timeout_minutes": timeout}
    )
