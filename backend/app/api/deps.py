from datetime import datetime, timezone
from urllib.parse import urlparse
import uuid

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AppException
from app.core.security import TokenError, constant_time_compare, decode_access_token
from app.db.session import get_db
from app.models.user import User
from app.models.user_session import UserSession

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Validate Bearer JWT, verify active session, and return the authenticated user."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise AppException(
            "Authentication credentials were not provided",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="not_authenticated",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except TokenError as exc:
        raise AppException(
            "Invalid or expired authentication token",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_token",
        ) from exc

    now = datetime.now(timezone.utc)
    session = db.execute(
        select(UserSession).where(
            UserSession.id == payload.session_id,
            UserSession.user_id == payload.user_id,
        )
    ).scalar_one_or_none()

    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise AppException(
            "Session is invalid or has been revoked",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="session_revoked",
        )

    user = db.execute(
        select(User).where(User.id == payload.user_id)
    ).scalar_one_or_none()

    if user is None or not user.is_active or user.deleted_at is not None:
        raise AppException(
            "User account is inactive or unavailable",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="inactive_account",
        )

    request.state.session_id = session.id
    return user


def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Ensure the authenticated user account is active and not soft-deleted."""
    if not current_user.is_active or current_user.deleted_at is not None:
        raise AppException(
            "User account is inactive or unavailable",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="inactive_account",
        )
    return current_user


def get_current_verified_user(
    current_user: User = Depends(get_current_active_user),
) -> User:
    """Ensure the authenticated user has verified their email address."""
    if current_user.email_verified_at is None:
        raise AppException(
            "Email verification is required",
            status_code=status.HTTP_403_FORBIDDEN,
            code="email_not_verified",
        )
    return current_user


def _extract_request_origin(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin:
        cleaned = origin.strip().rstrip("/")
        if cleaned.lower() == "null":
            return None
        return cleaned

    referer = request.headers.get("referer")
    if not referer:
        return None
    parsed = urlparse(referer.strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    return None


def verify_csrf_for_cookie_request(request: Request) -> None:
    """Enforce custom-header and allowed-origin CSRF protection on cookie endpoints."""
    csrf_header = request.headers.get(settings.CSRF_HEADER_NAME)
    if not csrf_header or not constant_time_compare(csrf_header, settings.CSRF_HEADER_VALUE):
        raise AppException(
            "CSRF validation failed",
            status_code=status.HTTP_403_FORBIDDEN,
            code="csrf_validation_failed",
        )

    request_origin = _extract_request_origin(request)
    if not request_origin or request_origin not in settings.CORS_ALLOWED_ORIGINS:
        raise AppException(
            "Request origin is not permitted",
            status_code=status.HTTP_403_FORBIDDEN,
            code="csrf_origin_rejected",
        )


def ensure_user_owns_resource(
    resource_user_id: uuid.UUID,
    current_user: User,
) -> None:
    """Verify application-level ownership alongside database composite foreign keys."""
    if resource_user_id != current_user.id:
        raise AppException(
            "Resource not found",
            status_code=status.HTTP_404_NOT_FOUND,
            code="not_found",
        )
