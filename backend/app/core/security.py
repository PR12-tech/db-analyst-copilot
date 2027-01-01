import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import PwdlibError
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings


class TokenError(Exception):
    """Raised when a JWT is invalid, expired, or missing required claims."""


@dataclass(frozen=True)
class AccessTokenPayload:
    user_id: uuid.UUID
    session_id: uuid.UUID
    jti: str
    issued_at: datetime
    expires_at: datetime


def _build_password_hasher() -> PasswordHash:
    return PasswordHash(
        (
            Argon2Hasher(
                time_cost=settings.ARGON2_TIME_COST,
                memory_cost=settings.ARGON2_MEMORY_COST,
                parallelism=settings.ARGON2_PARALLELISM,
            ),
        )
    )


_password_hasher = _build_password_hasher()


def validate_password_policy(password: str) -> None:
    """Enforce practical length-based password policy without arbitrary composition rules."""
    if not isinstance(password, str) or not password.strip():
        raise ValueError("Password must not be empty or whitespace only")
    if len(password) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(
            f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long"
        )
    if len(password) > settings.PASSWORD_MAX_LENGTH:
        raise ValueError(
            f"Password must not exceed {settings.PASSWORD_MAX_LENGTH} characters"
        )


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash safely."""
    if not plain_password or not password_hash:
        return False
    try:
        return _password_hasher.verify(plain_password, password_hash)
    except (PwdlibError, ValueError, TypeError):
        return False


def create_access_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed HS256 JWT access token bound to a user and session."""
    now = datetime.now(timezone.utc)
    lifetime = expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    expires_at = now + lifetime

    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "type": "access",
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> AccessTokenPayload:
    """Decode and validate an access JWT including signature, expiry, and claims."""
    if not token or not isinstance(token, str):
        raise TokenError("Missing access token")

    try:
        decoded = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={
                "require": ["sub", "sid", "type", "iss", "aud", "iat", "exp", "jti"],
            },
        )
    except jwt.InvalidTokenError as exc:
        raise TokenError("Invalid or expired access token") from exc

    if decoded.get("type") != "access":
        raise TokenError("Invalid token type")

    try:
        user_id = uuid.UUID(str(decoded["sub"]))
        session_id = uuid.UUID(str(decoded["sid"]))
        jti = str(decoded["jti"])
        if not jti:
            raise ValueError("Empty jti")
        issued_at = datetime.fromtimestamp(int(decoded["iat"]), tz=timezone.utc)
        expires_at = datetime.fromtimestamp(int(decoded["exp"]), tz=timezone.utc)
    except (ValueError, TypeError, KeyError) as exc:
        raise TokenError("Malformed token claims") from exc

    return AccessTokenPayload(
        user_id=user_id,
        session_id=session_id,
        jti=jti,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_token: str) -> str:
    """Compute a hex-encoded SHA-256 hash for opaque token storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_compare(first: str, second: str) -> bool:
    """Compare two strings using constant-time comparison."""
    return hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8"))
