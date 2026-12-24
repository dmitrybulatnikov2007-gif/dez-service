"""Конфигурация. Все секреты читаются из .env, в коде их нет."""
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import URL

BASE_DIR = Path(__file__).resolve().parent.parent


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"В .env не задан {name}. Выполните: python manage.py setup")
    return value


def load_config() -> dict:
    load_dotenv(BASE_DIR / ".env")
    return {
        "SECRET_KEY": _required("FLASK_SECRET_KEY"),
        "ENCRYPTION_KEYS": _required("ENCRYPTION_KEYS"),
        "HMAC_KEY": _required("HMAC_KEY"),
        "SQLALCHEMY_DATABASE_URI": URL.create(
            "postgresql+psycopg2",
            username=_required("DB_USER"),
            password=_required("DB_PASSWORD"),
            host=os.environ.get("DB_HOST", "127.0.0.1"),
            port=int(os.environ.get("DB_PORT", "5433")),
            database=os.environ.get("DB_NAME", "dezservice"),
        ),
        "SQLALCHEMY_ENGINE_OPTIONS": {
            "pool_pre_ping": True,
            "connect_args": {"options": "-c timezone=UTC", "connect_timeout": 5},
        },
        # Cookie: недоступна из JS, только HTTPS (или localhost), не уходит на чужие сайты
        "SESSION_COOKIE_NAME": "ds_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SECURE": os.environ.get("COOKIE_SECURE", "1") == "1",
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=12),
        "WTF_CSRF_TIME_LIMIT": 3600,
        "MAX_CONTENT_LENGTH": 64 * 1024,
        # Аутентификация
        "BCRYPT_ROUNDS": 12,
        "SESSION_IDLE": timedelta(minutes=30),
        "SESSION_ABSOLUTE": timedelta(hours=12),
        "GUEST_ACCESS": timedelta(minutes=30),
        "LOGIN_MAX_FAILURES": 5,
        "LOGIN_LOCK": timedelta(minutes=15),
        # Лимиты: (попыток, секунд)
        "LIMIT_LOGIN": (20, 600),
        "LIMIT_REGISTER": (10, 3600),
        "LIMIT_ORDER": (10, 3600),
        "LIMIT_TRACK": (10, 900),
        "LIMIT_WARRANTY": (20, 900),
        # Конфиденциальность адресов
        "ADDRESS_RETENTION_DAYS": int(os.environ.get("ADDRESS_RETENTION_DAYS", "30")),
        "ADDRESS_REVEAL_DAILY_LIMIT": int(os.environ.get("ADDRESS_REVEAL_DAILY_LIMIT", "20")),
        "ADDRESS_OPEN_DAYS_BEFORE": 1,
    }
