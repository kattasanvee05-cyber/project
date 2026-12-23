from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pyotp

from app.models.backup import (
    enqueue_backup_job,
    get_backup_for_user,
    get_backup_job_for_user,
    set_backup_job_processing,
)
from app.models.credential import get_credential_for_user, list_credentials_for_user
from app.models.user import create_session_record, get_user_by_username
from app.services.automatic_backup_service import wait_for_backup
from app.services.encryption_service import store_key
from app.services.tigris_service import TigrisError
from database.db import get_db


PASSWORD = "VaultMasterPassword!2026"


def _register_and_activate(client, username):
    response = client.post(
        "/register",
        data={
            "username": username,
            "password": PASSWORD,
            "confirm_password": PASSWORD,
        },
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 201
    page = client.get("/totp/setup")
    match = re.search(r'<div class="code-box">([A-Z2-7]+)</div>', page.get_data(as_text=True))
    assert match is not None
    response = client.post(
        "/totp/setup",
        data={"totp_code": pyotp.TOTP(match.group(1)).now()},
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 200
    return PASSWORD


def _add_credential(client, *, password="SyntheticCredential!42"):
    return client.post(
        "/vault/credentials",
        data={
            "name": "Example Account",
            "url": "https://example.test",
            "username": "demo-user",
            "password": password,
            "notes": "private test note",
        },
        headers={"Accept": "application/json"},
    )


def test_security_report_requires_unlocked_vault_and_reports_health(
    client, unique_usernames, monkeypatch
):
    unauthorized = client.get("/api/security-report")
    assert unauthorized.status_code == 401
    assert unauthorized.is_json

    _register_and_activate(client, unique_usernames())
    monkeypatch.setattr("app.routes.vault.schedule_backup", lambda *args, **kwargs: None)
    credentials = [
        ("Weak account one", "password"),
        ("Weak account two", "password"),
        ("Strong account", "StrongPassword!2026"),
    ]
    for name, password in credentials:
        response = client.post(
            "/vault/credentials",
            data={
                "name": name,
                "username": "demo-user",
                "password": password,
            },
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 201

    response = client.get("/api/security-report")
    assert response.status_code == 200
    report = response.get_json()
    assert report == {
        "ok": True,
        "score": 33,
        "total": 3,
        "weak_count": 2,
        "reused_count": 2,
        "weak": ["Weak account one", "Weak account two"],
        "reused": ["Weak account one", "Weak account two"],
    }
    assert all(password not in response.get_data(as_text=True) for _, password in credentials)


def test_credential_crud_is_encrypted_and_user_scoped(
    app, client, unique_usernames, monkeypatch
):
    username = unique_usernames()
    _register_and_activate(client, username)
    password = "SyntheticCredential!42"
    monkeypatch.setattr(
        "app.services.automatic_backup_service.upload_backup",
        lambda _path, _bundle: None,
    )
    created = _add_credential(client, password=password)
    assert created.status_code == 201
    credential_id = created.get_json()["credential_id"]

    with app.app_context():
        user = get_user_by_username(username, get_db())
        row = get_credential_for_user(credential_id, user["user_id"], get_db())
        assert row is not None
        assert password.encode("utf-8") not in row["encrypted_record"]
        assert b"private test note" not in row["encrypted_record"]
        assert get_credential_for_user(credential_id, user["user_id"] + 1, get_db()) is None

    listed = client.get("/api/credentials")
    assert listed.status_code == 200
    assert listed.get_json()["credentials"][0]["name"] == "Example Account"
    assert "password" not in listed.get_json()["credentials"][0]

    revealed = client.get(f"/vault/credentials/{credential_id}/reveal")
    assert revealed.status_code == 200
    assert revealed.get_json()["credential"]["password"] == password
    assert revealed.get_json()["credential"]["notes"] == "private test note"

    edited = client.post(
        f"/vault/credentials/{credential_id}/edit",
        data={
            "name": "Updated Account",
            "url": "https://updated.example.test",
            "username": "updated-user",
            "password": "ReplacementSecret!43",
            "notes": "updated note",
        },
        headers={"Accept": "application/json"},
    )
    assert edited.status_code == 200
    assert client.get(f"/vault/credentials/{credential_id}/reveal").get_json()[
        "credential"
    ]["password"] == "ReplacementSecret!43"

    foreign_id = credential_id + 10000000
    json_headers = {"Accept": "application/json"}
    assert client.get(
        f"/vault/credentials/{foreign_id}/reveal",
        headers=json_headers,
    ).status_code == 404
    assert client.post(
        f"/vault/credentials/{foreign_id}/delete",
        headers=json_headers,
    ).status_code == 404
    assert client.post(
        f"/vault/credentials/{credential_id}/delete",
        headers=json_headers,
    ).status_code == 200
    with app.app_context():
        user = get_user_by_username(username, get_db())
        assert list_credentials_for_user(user["user_id"], get_db()) == []
        user_id = user["user_id"]
        generation = get_backup_job_for_user(user_id)["generation"]
    wait_for_backup(app, user_id, generation)


def test_credential_create_edit_delete_automatically_back_up_encrypted_vault(
    app, client, unique_usernames, monkeypatch
):
    username = unique_usernames()
    master_password = _register_and_activate(client, username)
    original_password = "BackupSecret!2026"
    uploaded: dict[str, bytes] = {}

    def fake_upload(object_path, encrypted_bundle):
        uploaded[object_path] = encrypted_bundle

    monkeypatch.setattr("app.services.automatic_backup_service.upload_backup", fake_upload)

    with app.app_context():
        user = get_user_by_username(username, get_db())
        user_id = user["user_id"]

    created = _add_credential(client, password=original_password)
    assert created.status_code == 201
    credential_id = created.get_json()["credential_id"]
    with app.app_context():
        generation = get_backup_job_for_user(user_id)["generation"]
    wait_for_backup(app, user_id, generation)
    with app.app_context():
        assert get_backup_job_for_user(user_id)["status"] == "successful"
    first_backup_id = client.get("/api/backups").get_json()["backups"][0]["backup_id"]

    edited = client.post(
        f"/vault/credentials/{credential_id}/edit",
        data={
            "name": "Edited Account",
            "url": "https://updated.example.test",
            "username": "updated-demo",
            "password": "EditedBackupSecret!23",
            "notes": "edited synthetic note",
        },
        headers={"Accept": "application/json"},
    )
    assert edited.status_code == 200
    with app.app_context():
        generation = get_backup_job_for_user(user_id)["generation"]
    wait_for_backup(app, user_id, generation)

    deleted = client.post(
        f"/vault/credentials/{credential_id}/delete",
        headers={"Accept": "application/json"},
    )
    assert deleted.status_code == 200
    with app.app_context():
        generation = get_backup_job_for_user(user_id)["generation"]
    wait_for_backup(app, user_id, generation)

    assert len(uploaded) == 3
    for path, bundle in uploaded.items():
        assert path.startswith(f"users/{user_id}/")
        assert b"{" in bundle
        assert original_password.encode() not in bundle
        assert b"EditedBackupSecret!23" not in bundle
        assert b"demo-user" not in bundle
        assert master_password.encode() not in bundle
        assert json.loads(bundle)["ciphertext"]

    with app.app_context():
        backups = get_backup_for_user(first_backup_id, user_id, get_db())
        assert backups is not None
        assert backups["checksum_sha256"] == hashlib.sha256(
            uploaded[backups["remote_path"]]
        ).hexdigest()

    monkeypatch.setattr(
        "app.routes.backup.download_backup",
        lambda object_path: uploaded[object_path],
    )
    restored = client.post(
        f"/backups/{first_backup_id}/restore",
        data={"backup_master_password": master_password},
        headers={"Accept": "application/json"},
    )
    assert restored.status_code == 200
    current_credentials = client.get("/api/credentials").get_json()["credentials"]
    assert len(current_credentials) == 1
    restored_credential = client.get(
        f"/vault/credentials/{current_credentials[0]['id']}/reveal"
    ).get_json()["credential"]
    assert restored_credential["password"] == original_password
    with app.app_context():
        generation = get_backup_job_for_user(user_id)["generation"]
    wait_for_backup(app, user_id, generation)

    with app.app_context():
        other_username = unique_usernames()
        conn = get_db()
        other_user_id = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) RETURNING user_id",
            (other_username, "test-only-hash"),
        ).fetchone()["user_id"]
        conn.commit()
        other_sid = secrets.token_urlsafe(32)
        create_session_record(other_sid, other_user_id, vault_unlocked=True)
        store_key(other_sid, b"o" * 32)
    other_client = app.test_client()
    with other_client.session_transaction() as other_session:
        other_session["sid"] = other_sid
        other_session["user_id"] = other_user_id
    forbidden = other_client.post(
        f"/backups/{first_backup_id}/restore",
        data={"backup_master_password": master_password},
        headers={"Accept": "application/json"},
    )
    assert forbidden.status_code == 404


def test_tigris_failure_keeps_credential_and_sets_failed_status(
    app, client, unique_usernames, monkeypatch
):
    username = unique_usernames()
    _register_and_activate(client, username)
    monkeypatch.setattr("app.services.automatic_backup_service._MAX_ATTEMPTS", 1)
    from app.models import backup as backup_model

    original_retry = backup_model.set_backup_job_retry
    monkeypatch.setattr(
        "app.services.automatic_backup_service.set_backup_job_retry",
        lambda user_id, generation, attempts, _retry_at, error, max_attempts=5: original_retry(
            user_id,
            generation,
            attempts,
            datetime.now(timezone.utc) + timedelta(minutes=5),
            error,
            max_attempts=max_attempts,
        ),
    )

    def fail_upload(_path, _bundle):
        raise TigrisError("Tigris could not confirm the encrypted backup upload.")

    upload_attempts = 0

    def count_failed_upload(*args):
        nonlocal upload_attempts
        upload_attempts += 1
        return fail_upload(*args)

    monkeypatch.setattr(
        "app.services.automatic_backup_service.upload_backup", count_failed_upload
    )
    response = _add_credential(client, password="PersistedAfterCloudFailure!34")
    assert response.status_code == 201

    with app.app_context():
        user = get_user_by_username(username, get_db())
        user_id = user["user_id"]
        generation = get_backup_job_for_user(user_id)["generation"]
        rows = list_credentials_for_user(user_id, get_db())
    assert len(rows) == 1
    wait_for_backup(app, user_id, generation)
    for _ in range(3):
        assert client.get("/api/credentials").status_code == 200
    with app.app_context():
        job = get_backup_job_for_user(user_id)
        assert job["status"] == "failed"
        assert job["attempts"] == 1
    assert upload_attempts == 1


def test_concurrent_backup_workers_only_claim_a_generation_once(
    app, client, unique_usernames
):
    username = unique_usernames()
    _register_and_activate(client, username)
    with app.app_context():
        user = get_user_by_username(username, get_db())
        user_id = user["user_id"]
        generation = enqueue_backup_job(user_id)

    start = threading.Barrier(2)

    def claim_job():
        with app.app_context():
            start.wait(timeout=5)
            return set_backup_job_processing(user_id, generation)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: claim_job(), range(2)))

    assert sorted(results) == [False, True]
    with app.app_context():
        job = get_backup_job_for_user(user_id)
        assert job["status"] == "processing"
