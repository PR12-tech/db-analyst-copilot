import logging

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.logging import SensitiveDataFilter, sanitize_log_text, setup_logging

_VALID_TEST_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"


def test_settings_normalizes_and_validates_log_level() -> None:
    cfg = Settings(
        APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
        ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
        JWT_SECRET_KEY=_VALID_TEST_SECRET,
        LOG_LEVEL="debug",
        ENVIRONMENT="Staging",
    )

    assert cfg.LOG_LEVEL == "DEBUG"
    assert cfg.ENVIRONMENT == "staging"

    with pytest.raises(ValidationError):
        Settings(
            APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
            ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
            JWT_SECRET_KEY=_VALID_TEST_SECRET,
            LOG_LEVEL="VERBOSE",
        )


def test_settings_production_validation() -> None:
    prod_cfg = Settings(
        APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
        ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
        ENVIRONMENT="production",
        DEBUG=False,
        JWT_SECRET_KEY=_VALID_TEST_SECRET,
        REFRESH_COOKIE_SECURE=True,
        CORS_ALLOWED_ORIGINS="https://app.example.com",
        SMTP_HOST="smtp.example.com",
        EMAIL_FROM_ADDRESS="no-reply@example.com",
        SMTP_USERNAME="smtp-user",
        SMTP_PASSWORD="smtp-password",
    )
    assert prod_cfg.ENVIRONMENT == "production"

    # Reject insecure production settings (DEBUG=True, insecure cookie, missing SMTP creds)
    with pytest.raises(ValidationError):
        Settings(
            APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
            ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
            ENVIRONMENT="production",
            DEBUG=True,
            JWT_SECRET_KEY=_VALID_TEST_SECRET,
            REFRESH_COOKIE_SECURE=False,
        )

    # Reject wildcard CORS origin
    with pytest.raises(ValidationError):
        Settings(
            APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
            ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
            JWT_SECRET_KEY=_VALID_TEST_SECRET,
            CORS_ALLOWED_ORIGINS="*",
        )

    # Reject placeholder or short JWT secret
    with pytest.raises(ValidationError):
        Settings(
            APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
            ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
            JWT_SECRET_KEY="CHANGE_ME_USE_A_RANDOM_64_CHAR_HEX_SECRET",
        )


def test_sanitize_log_text_masks_credentials() -> None:
    raw = (
        "Connecting to postgresql+psycopg://app_user:super_secret_pw@localhost:5434/db "
        'with password=my_pw and authorization=Bearer abc123xyz {"password": "json_pw"} '
        "https://app.local/verify?token=raw_verify_token&x=1"
    )
    masked = sanitize_log_text(raw)

    assert "super_secret_pw" not in masked
    assert "my_pw" not in masked
    assert "abc123xyz" not in masked
    assert "json_pw" not in masked
    assert "raw_verify_token" not in masked
    assert "app_user:***@localhost:5434" in masked


def test_sensitive_data_filter_masks_log_record() -> None:
    log_filter = SensitiveDataFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Failed DSN: %s",
        args=("postgresql+psycopg://u:hidden_pass@db:5432/app",),
        exc_info=None,
    )

    assert log_filter.filter(record) is True
    formatted = record.getMessage()
    assert "hidden_pass" not in formatted
    assert "u:***@" in formatted


def test_setup_logging_sets_requested_level() -> None:
    setup_logging("WARNING")
    assert logging.getLogger().level == logging.WARNING
    setup_logging()
