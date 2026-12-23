from __future__ import annotations

import re
import time

import pyotp

from app.models.user import get_session_record, get_totp_record, get_user_by_username, get_vault_key
from app.services.encryption_service import get_key
from config import TestingConfig
from database.db import get_db


PASSWORD = "CorrectMasterPassword!2026"


def _register(client, username: str, password: str = PASSWORD):
    return client.post(
        "/register",
        data={
            "username": username,
            "password": password,
            "confirm_password": password,
        },
        headers={"Accept": "application/json"},
    )


def _activate_totp(app, client):
    setup_page = client.get("/totp/setup")
    match = re.search(
        r'<div class="code-box">([A-Z2-7]+)</div>',
        setup_page.get_data(as_text=True),
    )
    assert match is not None
    secret = match.group(1)
    response = client.post(
        "/totp/setup",
        data={"totp_code": pyotp.TOTP(secret).now()},
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 200
    recovery_codes = response.get_json()["recovery_codes"]
    assert len(recovery_codes) == 10
    return secret, recovery_codes


def test_registration_inserts_argon2id_user_and_rejects_duplicate(
    app, client, unique_usernames
):
    username = unique_usernames()
    response = _register(client, username)
    assert response.status_code == 201
    assert response.get_json()["next_url"] == "/totp/setup"

    with app.app_context():
        conn = get_db()
        user = get_user_by_username(username, conn)
        assert user is not None
        assert user["password_hash"].startswith("$argon2id$")
        assert get_vault_key(user["user_id"], conn) is not None
        totp_record = get_totp_record(user["user_id"], conn)
        assert totp_record is not None
        assert totp_record["is_active"] is False

    duplicate = _register(client, username)
    assert duplicate.status_code == 409
    assert "already registered" in duplicate.get_json()["error"]


def test_login_totp_session_and_process_lockout(app, client, unique_usernames):
    username = unique_usernames()
    assert _register(client, username).status_code == 201
    secret, _recovery_codes = _activate_totp(app, client)
    client.post("/logout")

    wrong = client.post(
        "/login",
        data={"username": username, "password": "WrongMasterPassword!"},
        headers={"Accept": "application/json"},
    )
    assert wrong.status_code == 401

    login_response = client.post(
        "/login",
        data={"username": username, "password": PASSWORD},
        headers={"Accept": "application/json"},
    )
    assert login_response.status_code == 200
    assert login_response.get_json()["next_url"] == "/totp/verify"
    assert client.get("/dashboard.html").status_code == 302

    wrong_code = client.post(
        "/totp/verify",
        data={"totp_code": "000000"},
        headers={"Accept": "application/json"},
    )
    assert wrong_code.status_code == 401

    current_step = int(time.time() // 30)
    fresh_code = pyotp.TOTP(secret).at((current_step + 1) * 30)
    valid_code = client.post(
        "/totp/verify",
        data={"totp_code": fresh_code},
        headers={"Accept": "application/json"},
    )
    assert valid_code.status_code == 200
    assert client.get("/dashboard.html").status_code == 200
    for path in (
        "/vault.html",
        "/vault",
        "/security.html",
        "/settings.html",
        "/password_generator.html",
    ):
        assert client.get(path).status_code == 200
    assert client.get("/api/settings").get_json()["username"] == username

    with client.session_transaction() as browser_session:
        session_id = browser_session["sid"]
    with app.app_context():
        session_record = get_session_record(session_id, get_db())
        assert session_record["vault_unlocked"] is True
        assert get_key(session_id) is not None

    lockout_username = unique_usernames()
    for _ in range(5):
        response = client.post(
            "/login",
            data={"username": lockout_username, "password": "WrongPassword!"},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 401
    locked = client.post(
        "/login",
        data={"username": lockout_username, "password": PASSWORD},
        headers={"Accept": "application/json"},
    )
    assert locked.status_code == 423

    client.post("/logout")
    assert client.get("/dashboard.html").headers["Location"].endswith("/login.html")


def test_recovery_code_reenrolls_totp_and_is_single_use(app, client, unique_usernames):
    username = unique_usernames()
    assert _register(client, username).status_code == 201
    _secret, recovery_codes = _activate_totp(app, client)
    client.post("/logout")

    login_response = client.post(
        "/login",
        data={"username": username, "password": PASSWORD},
        headers={"Accept": "application/json"},
    )
    assert login_response.status_code == 200
    assert login_response.get_json()["next_url"] == "/totp/verify"
    recovery_response = client.post(
        "/recovery",
        data={"recovery_code": recovery_codes[0]},
        headers={"Accept": "application/json"},
    )
    assert recovery_response.status_code == 200
    assert recovery_response.get_json()["next_url"] == "/totp/setup"

    setup_page = client.get("/totp/setup")
    match = re.search(r'<div class="code-box">([A-Z2-7]+)</div>', setup_page.get_data(as_text=True))
    assert match is not None
    response = client.post(
        "/totp/setup",
        data={"totp_code": pyotp.TOTP(match.group(1)).now()},
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 200
    assert client.get("/dashboard.html").status_code == 200

    client.post("/logout")
    client.post(
        "/login",
        data={"username": username, "password": PASSWORD},
        headers={"Accept": "application/json"},
    )
    reused = client.post(
        "/recovery",
        data={"recovery_code": recovery_codes[0]},
        headers={"Accept": "application/json"},
    )
    assert reused.status_code == 401


def test_inactivity_timeout_discards_server_side_vault_key(app, client, unique_usernames):
    username = unique_usernames()
    assert _register(client, username).status_code == 201
    _activate_totp(app, client)
    with client.session_transaction() as browser_session:
        session_id = browser_session["sid"]
        browser_session["vault_timeout_minutes"] = 1

    with app.app_context():
        conn = get_db()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE sessions
                SET last_activity_at = CURRENT_TIMESTAMP - INTERVAL '2 minutes'
                WHERE session_id = %s
                """,
                (session_id,),
            )
        conn.commit()

    response = client.get("/api/credentials")
    assert response.status_code == 401
    assert get_key(session_id) is None


def test_authenticated_request_joins_user_and_session_and_throttles_activity_writes(
    app, client, unique_usernames, monkeypatch
):
    username = unique_usernames()
    assert _register(client, username).status_code == 201
    _activate_totp(app, client)
    with client.session_transaction() as browser_session:
        session_id = browser_session["sid"]

    with app.app_context():
        conn = get_db()
        conn.execute(
            "UPDATE sessions SET last_activity_at = CURRENT_TIMESTAMP WHERE session_id = %s",
            (session_id,),
        )
        conn.commit()

    from app import security

    read_count = 0
    touch_count = 0
    original_read = security.get_authenticated_session
    original_touch = security.touch_session

    def count_reads(*args, **kwargs):
        nonlocal read_count
        read_count += 1
        return original_read(*args, **kwargs)

    def count_touches(*args, **kwargs):
        nonlocal touch_count
        touch_count += 1
        return original_touch(*args, **kwargs)

    monkeypatch.setattr(security, "get_authenticated_session", count_reads)
    monkeypatch.setattr(security, "touch_session", count_touches)

    assert client.get("/api/settings").status_code == 200
    assert client.get("/api/settings").status_code == 200
    assert read_count == 2
    assert touch_count == 0

    with app.app_context():
        conn = get_db()
        conn.execute(
            """
            UPDATE sessions
            SET last_activity_at = CURRENT_TIMESTAMP - INTERVAL '20 seconds'
            WHERE session_id = %s
            """,
            (session_id,),
        )
        conn.commit()

    assert client.get("/api/settings").status_code == 200
    assert read_count == 3
    assert touch_count == 1


def test_csrf_protects_authentication_posts():
    from app import create_app

    class CsrfEnabledConfig(TestingConfig):
        TESTING = True
        WTF_CSRF_ENABLED = True

    csrf_app = create_app(CsrfEnabledConfig, init_database=False)
    response = csrf_app.test_client().post(
        "/login",
        data={"username": "not-a-real-user", "password": "no-password"},
    )
    assert response.status_code == 400
