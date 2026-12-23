from __future__ import annotations

import re
import time

import pyotp

from app.services.encryption_service import get_key


OLD_PASSWORD = "SettingsMasterPassword!2026"
NEW_PASSWORD = "UpdatedMasterPassword!2026"


def test_profile_password_rotation_and_timeout(app, client, unique_usernames, monkeypatch):
    username = unique_usernames()
    registered = client.post(
        "/register",
        data={
            "username": username,
            "password": OLD_PASSWORD,
            "confirm_password": OLD_PASSWORD,
        },
        headers={"Accept": "application/json"},
    )
    assert registered.status_code == 201
    setup_page = client.get("/totp/setup")
    match = re.search(
        r'<div class="code-box">([A-Z2-7]+)</div>',
        setup_page.get_data(as_text=True),
    )
    assert match is not None
    totp_secret = match.group(1)
    activated = client.post(
        "/totp/setup",
        data={"totp_code": pyotp.TOTP(totp_secret).now()},
        headers={"Accept": "application/json"},
    )
    assert activated.status_code == 200
    with client.session_transaction() as browser_session:
        vault_key = get_key(browser_session["sid"])
    assert vault_key is not None

    from app.models import backup as backup_model
    from app.services import automatic_backup_service

    backup_job_reads = 0
    original_backup_job_read = backup_model.get_backup_job_for_user

    def count_backup_job_reads(*args, **kwargs):
        nonlocal backup_job_reads
        backup_job_reads += 1
        return original_backup_job_read(*args, **kwargs)

    monkeypatch.setattr(
        automatic_backup_service, "get_backup_job_for_user", count_backup_job_reads
    )
    settings_response = client.get("/api/settings")
    assert settings_response.status_code == 200
    assert "backup_status" not in settings_response.get_json()
    assert "backup_last_success_at" not in settings_response.get_json()
    assert client.get("/api/settings").status_code == 200
    assert backup_job_reads == 1

    updated_username = unique_usernames()
    profile = client.post(
        "/settings/profile",
        data={"username": updated_username},
        headers={"Accept": "application/json"},
    )
    assert profile.status_code == 200
    assert profile.get_json()["username"] == updated_username

    timeout = client.post(
        "/settings/timeout",
        data={"timeout_minutes": "1"},
        headers={"Accept": "application/json"},
    )
    assert timeout.status_code == 200
    assert timeout.get_json()["vault_timeout_minutes"] == 1

    password_change = client.post(
        "/settings/password",
        data={
            "current_password": OLD_PASSWORD,
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
        },
        headers={"Accept": "application/json"},
    )
    assert password_change.status_code == 200
    with client.session_transaction() as browser_session:
        assert get_key(browser_session["sid"]) == vault_key

    client.post("/logout")
    old_login = client.post(
        "/login",
        data={"username": updated_username, "password": OLD_PASSWORD},
        headers={"Accept": "application/json"},
    )
    assert old_login.status_code == 401
    new_login = client.post(
        "/login",
        data={"username": updated_username, "password": NEW_PASSWORD},
        headers={"Accept": "application/json"},
    )
    assert new_login.status_code == 200
    assert new_login.get_json()["next_url"] == "/totp/verify"
    code = pyotp.TOTP(totp_secret).at((int(time.time() // 30) + 1) * 30)
    verified = client.post(
        "/totp/verify",
        data={"totp_code": code},
        headers={"Accept": "application/json"},
    )
    assert verified.status_code == 200
