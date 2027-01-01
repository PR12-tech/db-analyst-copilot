from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
VALID_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
_INSECURE_SECRET_MARKERS = ("change_me", "changeme", "placeholder", "default", "secret")


class Settings(BaseSettings):
    APP_NAME: str = "DB Analyst Copilot"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    ENVIRONMENT: str = "development"

    APP_DATABASE_URL: str
    ANALYTICAL_DATABASE_URL: str

    LOG_LEVEL: str = "INFO"

    # Authentication & JWT
    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "db-analyst-copilot"
    JWT_AUDIENCE: str = "db-analyst-copilot-api"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS: int = 24
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30

    # Password policy & Argon2id
    PASSWORD_MIN_LENGTH: int = 12
    PASSWORD_MAX_LENGTH: int = 128
    ARGON2_TIME_COST: int = 3
    ARGON2_MEMORY_COST: int = 65536
    ARGON2_PARALLELISM: int = 4

    # Refresh cookie, CSRF & CORS
    REFRESH_COOKIE_NAME: str = "refresh_token"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"
    REFRESH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    REFRESH_COOKIE_SECURE: bool = False
    REFRESH_COOKIE_DOMAIN: str | None = None
    CSRF_HEADER_NAME: str = "X-CSRF-Protection"
    CSRF_HEADER_VALUE: str = "1"
    FRONTEND_BASE_URL: str = "http://localhost:3000"
    CORS_ALLOWED_ORIGINS: Annotated[list[str], NoDecode] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Email / SMTP
    EMAIL_ENABLED: bool = True
    EMAIL_FROM_ADDRESS: str = "no-reply@db-analyst-copilot.local"
    EMAIL_FROM_NAME: str = "DB Analyst Copilot"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_USE_TLS: bool = False
    SMTP_STARTTLS: bool = False
    SMTP_TIMEOUT_SECONDS: int = 10

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in VALID_LOG_LEVELS:
            allowed = ", ".join(sorted(VALID_LOG_LEVELS))
            raise ValueError(f"LOG_LEVEL must be one of: {allowed}")
        return normalized

    @field_validator("ENVIRONMENT")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized != "HS256":
            raise ValueError("JWT_ALGORITHM must be HS256")
        return normalized

    @field_validator("REFRESH_COOKIE_SAMESITE", mode="before")
    @classmethod
    def normalize_samesite(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                import json

                loaded = json.loads(stripped)
                origins = [str(item).strip().rstrip("/") for item in loaded if str(item).strip()]
            else:
                origins = [item.strip().rstrip("/") for item in stripped.split(",") if item.strip()]
        elif isinstance(value, list):
            origins = [str(item).strip().rstrip("/") for item in value if str(item).strip()]
        else:
            raise ValueError("CORS_ALLOWED_ORIGINS must be a list or comma-separated string")

        if "*" in origins:
            raise ValueError(
                "Wildcard '*' is not allowed in CORS_ALLOWED_ORIGINS with credentialed cookies"
            )
        return origins

    @field_validator("FRONTEND_BASE_URL")
    @classmethod
    def normalize_frontend_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("FRONTEND_BASE_URL must start with http:// or https://")
        return cleaned

    @field_validator("SMTP_USERNAME", "SMTP_PASSWORD", "REFRESH_COOKIE_DOMAIN", mode="before")
    @classmethod
    def empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_security_configuration(self) -> "Settings":
        secret_lower = self.JWT_SECRET_KEY.strip().lower()
        if len(self.JWT_SECRET_KEY.strip()) < 32 or any(
            marker in secret_lower for marker in _INSECURE_SECRET_MARKERS
        ):
            raise ValueError(
                "JWT_SECRET_KEY must be at least 32 characters and not use a placeholder value"
            )

        if self.PASSWORD_MIN_LENGTH < 12 or self.PASSWORD_MAX_LENGTH < self.PASSWORD_MIN_LENGTH:
            raise ValueError("Invalid password length policy configuration")

        if self.REFRESH_COOKIE_SAMESITE == "none" and not self.REFRESH_COOKIE_SECURE:
            raise ValueError("REFRESH_COOKIE_SECURE must be True when SameSite=none")

        if self.SMTP_USE_TLS and self.SMTP_STARTTLS:
            raise ValueError("SMTP_USE_TLS and SMTP_STARTTLS cannot both be enabled")

        if self.ENVIRONMENT == "production":
            if self.DEBUG:
                raise ValueError("DEBUG must be False in production")
            if not self.REFRESH_COOKIE_SECURE:
                raise ValueError("REFRESH_COOKIE_SECURE must be True in production")
            if not self.CORS_ALLOWED_ORIGINS:
                raise ValueError("CORS_ALLOWED_ORIGINS must not be empty in production")
            if not self.EMAIL_ENABLED:
                raise ValueError("EMAIL_ENABLED must be True in production")
            if not self.SMTP_HOST or not self.EMAIL_FROM_ADDRESS:
                raise ValueError("Production SMTP_HOST and EMAIL_FROM_ADDRESS are required")
            if not self.SMTP_USERNAME or not self.SMTP_PASSWORD:
                raise ValueError("Production SMTP credentials are required")

        return self

    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


settings = Settings()
