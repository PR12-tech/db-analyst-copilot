import logging
import re
import sys

from app.core.config import settings

_URL_CREDENTIAL_PATTERN = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)"
)
_SECRET_KV_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|refresh_token|access_token|api_key|encryption_key|authorization|jwt_secret_key|smtp_password)\s*([=:])\s*([^\s,;'\"]+)"
)
_JSON_SECRET_PATTERN = re.compile(
    r'(?i)"(password|passwd|secret|token|refresh_token|access_token|api_key|encryption_key|authorization)"\s*:\s*"([^"]*)"'
)
_QUERY_TOKEN_PATTERN = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|reset_token|code)=)([^&\s]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")


def sanitize_log_text(text: str) -> str:
    """Mask URL passwords, secret key-value pairs, JSON/query secrets, and bearer tokens."""
    masked = _URL_CREDENTIAL_PATTERN.sub(r"\1***\3", text)
    masked = _BEARER_PATTERN.sub(r"\1***", masked)
    masked = _QUERY_TOKEN_PATTERN.sub(r"\1***", masked)
    masked = _JSON_SECRET_PATTERN.sub(r'"\1": "***"', masked)
    masked = _SECRET_KV_PATTERN.sub(r"\1\2***", masked)
    return masked


class SensitiveDataFilter(logging.Filter):
    """Filter log records to prevent accidental secret leakage."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = sanitize_log_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: sanitize_log_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    sanitize_log_text(a) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def setup_logging(log_level: str | None = None) -> None:
    """Configure centralized application logging."""
    level_name = (log_level or settings.LOG_LEVEL).strip().upper()
    numeric_level = getattr(logging, level_name, logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Replace existing stream handlers to avoid duplicate output across reloads
    root_logger.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)
    handler.setFormatter(formatter)
    handler.addFilter(SensitiveDataFilter())
    root_logger.addHandler(handler)

    # Keep verbose third-party loggers bounded unless explicitly debugging
    sqlalchemy_level = logging.INFO if numeric_level == logging.DEBUG else logging.WARNING
    logging.getLogger("sqlalchemy.engine").setLevel(sqlalchemy_level)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a module logger."""
    return logging.getLogger(name)
