import logging

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.logging import SensitiveDataFilter, sanitize_log_text, setup_logging


def test_settings_normalizes_and_validates_log_level() -> None:
    cfg = Settings(
        APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
        ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
        LOG_LEVEL="debug",
        ENVIRONMENT="Production",
    )

    assert cfg.LOG_LEVEL == "DEBUG"
    assert cfg.ENVIRONMENT == "production"

    with pytest.raises(ValidationError):
        Settings(
            APP_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5434/db_analyst_app",
            ANALYTICAL_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5433/db_analyst",
            LOG_LEVEL="VERBOSE",
        )


def test_sanitize_log_text_masks_credentials() -> None:
    raw = (
        "Connecting to postgresql+psycopg://app_user:super_secret_pw@localhost:5434/db "
        "with password=my_pw and authorization=Bearer abc123xyz"
    )
    masked = sanitize_log_text(raw)

    assert "super_secret_pw" not in masked
    assert "my_pw" not in masked
    assert "abc123xyz" not in masked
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
