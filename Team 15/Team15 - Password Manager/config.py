import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base application configuration."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
    DATABASE_URL = os.environ.get("DATABASE_URL")

    FLASK_ENV = os.environ.get("FLASK_ENV", "production")
    DEBUG = False
    TESTING = False

    SESSION_COOKIE_NAME = "team15_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), default=False
    )
    PERMANENT_SESSION_LIFETIME = timedelta(days=1)
    MAX_CONTENT_LENGTH = 26 * 1024 * 1024

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600


class DevelopmentConfig(Config):
    DEBUG = _parse_bool(os.environ.get("FLASK_DEBUG"), default=True)


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), default=True
    )


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False
    SECRET_KEY = "test-secret-key-not-for-production"


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
