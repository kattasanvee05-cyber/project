from __future__ import annotations

import secrets

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for
from psycopg.errors import UniqueViolation

from app.routes.common import wants_json
from app.models.user import (
    create_session_record,
    create_user_with_vault_key,
    delete_session_record,
    get_totp_record,
    get_user_by_username,
    get_vault_key_row,
    is_user_locked_out,
    record_failed_attempt,
    reset_failed_attempts,
    set_session_unlocked,
    upsert_totp_secret,
)
from app.services.encryption_service import (
    derive_kek,
    discard_key,
    discard_pending_key,
    generate_kdf_salt,
    generate_vault_key,
    get_default_kdf_params_json,
    hash_password,
    store_pending_key,
    unwrap_vault_key,
    verify_password,
    wrap_vault_key,
)
from app.services.totp_service import encrypt_totp_secret, generate_totp_secret
from database.db import transaction

auth_bp = Blueprint("auth", __name__)

MIN_MASTER_PW_LEN = 12
MAX_MASTER_PW_LEN = 128


def _forget_backup_key(session_id: str | None) -> None:
    from app.services.automatic_backup_service import forget_active_key

    forget_active_key(session_id)


def _auth_error(message: str, status: int):
    if wants_json():
        return jsonify({"ok": False, "error": message}), status
    flash(message, "danger")
    return render_template("login.html", mode="login"), status


def _auth_success(message: str, next_url: str, status: int = 200):
    if wants_json():
        return jsonify({"ok": True, "message": message, "next_url": next_url}), status
    flash(message, "success")
    return redirect(next_url)


@auth_bp.route("/")
def index():
    if g.get("vault_unlocked"):
        return redirect(url_for("vault.vault_view"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", mode="register")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    if not username or len(username) < 3 or len(username) > 50:
        message = "Username must be between 3 and 50 characters."
        if wants_json():
            return jsonify({"ok": False, "error": message}), 400
        flash(message, "danger")
        return render_template("register.html", mode="register"), 400

    if len(password) < MIN_MASTER_PW_LEN or len(password) > MAX_MASTER_PW_LEN:
        message = f"Master password must be between {MIN_MASTER_PW_LEN} and {MAX_MASTER_PW_LEN} characters."
        if wants_json():
            return jsonify({"ok": False, "error": message}), 400
        flash(message, "danger")
        return render_template("register.html", mode="register"), 400

    if password != confirm_password:
        message = "Master passwords do not match."
        if wants_json():
            return jsonify({"ok": False, "error": message}), 400
        flash(message, "danger")
        return render_template("register.html", mode="register"), 400

    if get_user_by_username(username) is not None:
        message = "That username is already registered."
        if wants_json():
            return jsonify({"ok": False, "error": message}), 409
        flash(message, "danger")
        return render_template("register.html", mode="register"), 409

    # Separate salts for password verification hash and KEK derivation
    password_hash = hash_password(password)
    kdf_salt = generate_kdf_salt()
    kdf_params = get_default_kdf_params_json()
    kek = derive_kek(password, kdf_salt, kdf_params)

    vault_key = generate_vault_key()
    wrapped_vault_key, wrap_nonce = wrap_vault_key(vault_key, kek)

    totp_secret = generate_totp_secret()
    secret_encrypted, secret_nonce = encrypt_totp_secret(totp_secret, vault_key)

    try:
        with transaction() as db:
            user_id = create_user_with_vault_key(
                username=username,
                password_hash=password_hash,
                wrapped_vault_key=wrapped_vault_key,
                wrap_nonce=wrap_nonce,
                kdf_salt=kdf_salt,
                kdf_params=kdf_params,
                db=db,
            )
            upsert_totp_secret(
                user_id=user_id,
                secret_encrypted=secret_encrypted,
                secret_nonce=secret_nonce,
                is_active=False,
                db=db,
            )
    except UniqueViolation:
        message = "That username is already registered."
        if wants_json():
            return jsonify({"ok": False, "error": message}), 409
        flash(message, "danger")
        return render_template("register.html", mode="register"), 409

    old_sid = session.get("sid")
    if old_sid:
        _forget_backup_key(old_sid)
        discard_key(old_sid)
        discard_pending_key(old_sid)
        delete_session_record(old_sid)

    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user_id, vault_unlocked=False)
    store_pending_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid
    session["user_id"] = user_id

    return _auth_success("Account created.", url_for("totp.setup"), 201)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", mode="login")

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    user = get_user_by_username(username)
    if user is None:
        if is_user_locked_out(None, username):
            return _auth_error("Invalid credentials or account temporarily locked.", 423)
        record_failed_attempt(None, username=username)
        return _auth_error("Invalid credentials or account temporarily locked.", 401)

    if is_user_locked_out(user, username):
        return _auth_error("Invalid credentials or account temporarily locked.", 423)

    if not verify_password(password, user["password_hash"]):
        record_failed_attempt(user["user_id"])
        return _auth_error("Invalid credentials or account temporarily locked.", 401)

    reset_failed_attempts(user["user_id"])

    vk_row = get_vault_key_row(user["user_id"])
    if vk_row is None:
        return _auth_error("Vault key metadata is unavailable.", 500)

    kek = derive_kek(password, vk_row["kdf_salt"], vk_row["kdf_params"])
    vault_key = unwrap_vault_key(vk_row["wrapped_vault_key"], vk_row["wrap_nonce"], kek)

    old_sid = session.get("sid")
    if old_sid:
        _forget_backup_key(old_sid)
        discard_key(old_sid)
        discard_pending_key(old_sid)
        delete_session_record(old_sid)

    new_sid = secrets.token_urlsafe(32)
    create_session_record(new_sid, user["user_id"], vault_unlocked=False)
    store_pending_key(new_sid, vault_key)
    session.clear()
    session["sid"] = new_sid
    session["user_id"] = user["user_id"]

    totp_row = get_totp_record(user["user_id"])
    if totp_row is None or not totp_row["is_active"]:
        if totp_row is None:
            secret = generate_totp_secret()
            enc_sec, sec_nonce = encrypt_totp_secret(secret, vault_key)
            upsert_totp_secret(user["user_id"], enc_sec, sec_nonce, is_active=False)
        return _auth_success("Password verified.", url_for("totp.setup"))

    return _auth_success("Password verified.", url_for("totp.verify"))


@auth_bp.route("/lock", methods=["POST"])
def lock_vault():
    sid = session.get("sid")
    if sid:
        _forget_backup_key(sid)
        discard_key(sid)
        discard_pending_key(sid)
        set_session_unlocked(sid, False)
    flash("Vault locked.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    sid = session.get("sid")
    if sid:
        _forget_backup_key(sid)
        discard_key(sid)
        discard_pending_key(sid)
        delete_session_record(sid)
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
