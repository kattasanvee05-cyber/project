from __future__ import annotations

import uuid

import pytest

from app import create_app
from app.services.encryption_service import clear_all_keys
from config import TestingConfig
from database.db import get_db


class PostgreSQLTestConfig(TestingConfig):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False


@pytest.fixture(scope="session")
def app():
    application = create_app(PostgreSQLTestConfig)
    yield application
    clear_all_keys()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def unique_usernames(app):
    usernames: list[str] = []

    def create_username() -> str:
        username = f"it_{uuid.uuid4().hex}"
        usernames.append(username)
        return username

    yield create_username

    with app.app_context():
        conn = get_db()
        with conn.transaction():
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT user_id FROM users WHERE username = ANY(%s)",
                    (usernames,),
                )
                user_ids = [row["user_id"] for row in cursor.fetchall()]
                for user_id in user_ids:
                    for table in (
                        "backup_jobs",
                        "backups",
                        "recovery_codes",
                        "totp",
                        "sessions",
                        "credentials",
                        "cloud_storage",
                        "vault_keys",
                    ):
                        cursor.execute(
                            f"DELETE FROM {table} WHERE user_id = %s",
                            (user_id,),
                        )
                    cursor.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
        conn.commit()
        clear_all_keys()
