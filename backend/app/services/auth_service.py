from datetime import datetime, timedelta, timezone
import uuid

from fastapi import status
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AppException
from app.core.logging import get_logger
from app.core.security import (
    create_access_token,
    generate_opaque_token,
    hash_password,
    hash_token,
    validate_password_policy,
    verify_password,
)
from app.models.account_token import AccountToken
from app.models.user import User
from app.models.user_session import UserSession
from app.services.email_service import EmailService

logger = get_logger(__name__)

EMAIL_VERIFICATION_PURPOSE = "email_verification"
PASSWORD_RESET_PURPOSE = "password_reset"


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for storage and lookup."""
    return email.strip().lower()


def _create_account_token(
    db: Session,
    *,
    user_id,
    purpose: str,
    expires_delta: timedelta,
) -> str:
    raw_token = generate_opaque_token()
    now = datetime.now(timezone.utc)
    token_row = AccountToken(
        user_id=user_id,
        purpose=purpose,
        token_hash=hash_token(raw_token),
        expires_at=now + expires_delta,
    )
    db.add(token_row)
    return raw_token


def _invalidate_outstanding_tokens(
    db: Session,
    *,
    user_id,
    purpose: str,
    now: datetime,
) -> None:
    db.execute(
        update(AccountToken)
        .where(
            AccountToken.user_id == user_id,
            AccountToken.purpose == purpose,
            AccountToken.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )


def register_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str | None,
    email_service: EmailService,
) -> User:
    """Register a new user, enforce uniqueness across all states, and send verification email."""
    normalized_email = normalize_email(email)
    try:
        validate_password_policy(password)
    except ValueError as exc:
        raise AppException(
            str(exc),
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="weak_password",
        ) from exc

    # Serialize concurrent registrations for the same normalized email, including inactive/deleted rows.
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:email))"),
        {"email": normalized_email},
    )

    existing_user = db.execute(
        select(User.id).where(func.lower(User.email) == normalized_email).limit(1)
    ).scalar_one_or_none()

    if existing_user is not None:
        raise AppException(
            "Unable to complete registration with the provided email address",
            status_code=status.HTTP_409_CONFLICT,
            code="email_already_registered",
        )

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        full_name=full_name,
        is_active=True,
    )
    db.add(user)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppException(
            "Unable to complete registration with the provided email address",
            status_code=status.HTTP_409_CONFLICT,
            code="email_already_registered",
        ) from exc

    raw_token = _create_account_token(
        db,
        user_id=user.id,
        purpose=EMAIL_VERIFICATION_PURPOSE,
        expires_delta=timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS),
    )
    db.flush()

    try:
        email_service.send_verification_email(
            to_email=user.email,
            token=raw_token,
            full_name=user.full_name,
        )
    except Exception:
        db.rollback()
        raise

    db.commit()
    db.refresh(user)
    logger.info("Registered user_id=%s", user.id)
    return user


def verify_email_token(db: Session, *, token: str) -> None:
    """Verify a user's email address using a one-time verification token."""
    now = datetime.now(timezone.utc)
    token_digest = hash_token(token)

    token_row = db.execute(
        select(AccountToken)
        .where(AccountToken.token_hash == token_digest)
        .with_for_update()
    ).scalar_one_or_none()

    if (
        token_row is None
        or token_row.purpose != EMAIL_VERIFICATION_PURPOSE
        or token_row.consumed_at is not None
        or token_row.expires_at <= now
    ):
        raise AppException(
            "Invalid or expired verification token",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_verification_token",
        )

    user = db.execute(
        select(User).where(User.id == token_row.user_id).with_for_update()
    ).scalar_one_or_none()

    if user is None or not user.is_active or user.deleted_at is not None:
        raise AppException(
            "Invalid or expired verification token",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_verification_token",
        )

    if user.email_verified_at is not None:
        raise AppException(
            "Email address is already verified",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="email_already_verified",
        )

    user.email_verified_at = now
    token_row.consumed_at = now
    _invalidate_outstanding_tokens(
        db,
        user_id=user.id,
        purpose=EMAIL_VERIFICATION_PURPOSE,
        now=now,
    )
    db.commit()
    logger.info("Verified email for user_id=%s", user.id)


def resend_verification_email(
    db: Session,
    *,
    email: str,
    email_service: EmailService,
) -> None:
    """Re-issue an email verification token for an active, unverified account."""
    normalized_email = normalize_email(email)
    user = db.execute(
        select(User).where(
            func.lower(User.email) == normalized_email,
            User.is_active.is_(True),
            User.deleted_at.is_(None),
        )
    ).scalar_one_or_none()

    if user is None or user.email_verified_at is not None:
        return

    now = datetime.now(timezone.utc)
    _invalidate_outstanding_tokens(
        db,
        user_id=user.id,
        purpose=EMAIL_VERIFICATION_PURPOSE,
        now=now,
    )
    raw_token = _create_account_token(
        db,
        user_id=user.id,
        purpose=EMAIL_VERIFICATION_PURPOSE,
        expires_delta=timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS),
    )
    db.flush()

    try:
        email_service.send_verification_email(
            to_email=user.email,
            token=raw_token,
            full_name=user.full_name,
        )
    except Exception:
        db.rollback()
        raise

# Pre-computed dummy Argon2id hash to equalize invalid-email login timing.
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-equalization")


def _revoke_all_user_sessions(
    db: Session,
    *,
    user_id: uuid.UUID,
    now: datetime,
) -> int:
    result = db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    return int(result.rowcount or 0)


def login_user(
    db: Session,
    *,
    email: str,
    password: str,
) -> tuple[User, UserSession, str, str]:
    """Authenticate a verified active user and create a new refresh session."""
    normalized_email = normalize_email(email)
    user = db.execute(
        select(User).where(
            func.lower(User.email) == normalized_email,
            User.is_active.is_(True),
            User.deleted_at.is_(None),
        )
    ).scalar_one_or_none()

    if user is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        raise AppException(
            "Invalid email or password",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_credentials",
        )

    if not verify_password(password, user.password_hash):
        raise AppException(
            "Invalid email or password",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_credentials",
        )

    if user.email_verified_at is None:
        raise AppException(
            "Email address must be verified before logging in",
            status_code=status.HTTP_403_FORBIDDEN,
            code="email_not_verified",
        )

    now = datetime.now(timezone.utc)
    raw_refresh_token = generate_opaque_token()
    session = UserSession(
        user_id=user.id,
        refresh_token_hash=hash_token(raw_refresh_token),
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    user.last_login_at = now
    db.add(session)
    db.flush()

    access_token = create_access_token(user_id=user.id, session_id=session.id)
    db.commit()
    db.refresh(user)
    db.refresh(session)
    logger.info("Authenticated user_id=%s session_id=%s", user.id, session.id)
    return user, session, access_token, raw_refresh_token


def refresh_user_session(
    db: Session,
    *,
    raw_refresh_token: str,
) -> tuple[User, UserSession, str, str]:
    """Rotate a refresh token atomically with row locking and reuse detection."""
    now = datetime.now(timezone.utc)
    token_digest = hash_token(raw_refresh_token)

    session = db.execute(
        select(UserSession)
        .where(UserSession.refresh_token_hash == token_digest)
        .with_for_update()
    ).scalar_one_or_none()

    if session is None:
        raise AppException(
            "Invalid or expired refresh token",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_refresh_token",
        )

    if session.revoked_at is not None:
        revoked_count = _revoke_all_user_sessions(db, user_id=session.user_id, now=now)
        db.commit()
        logger.warning(
            "Refresh token reuse detected for user_id=%s; revoked %s active sessions",
            session.user_id,
            revoked_count,
        )
        raise AppException(
            "Refresh token reuse detected",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="refresh_token_reused",
        )

    if session.expires_at <= now:
        session.revoked_at = now
        db.commit()
        raise AppException(
            "Invalid or expired refresh token",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="refresh_token_expired",
        )

    user = db.execute(
        select(User).where(User.id == session.user_id)
    ).scalar_one_or_none()

    if (
        user is None
        or not user.is_active
        or user.deleted_at is not None
        or user.email_verified_at is None
    ):
        session.revoked_at = now
        db.commit()
        raise AppException(
            "User account is inactive or unavailable",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="inactive_account",
        )

    session.revoked_at = now
    new_raw_refresh = generate_opaque_token()
    new_session = UserSession(
        user_id=user.id,
        refresh_token_hash=hash_token(new_raw_refresh),
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(new_session)
    db.flush()

    access_token = create_access_token(user_id=user.id, session_id=new_session.id)
    db.commit()
    db.refresh(user)
    db.refresh(new_session)
    logger.info("Rotated session user_id=%s new_session_id=%s", user.id, new_session.id)
    return user, new_session, access_token, new_raw_refresh


def logout_session(db: Session, *, raw_refresh_token: str | None) -> None:
    """Revoke the session corresponding to the supplied refresh token."""
    if not raw_refresh_token:
        return

    token_digest = hash_token(raw_refresh_token)
    session = db.execute(
        select(UserSession)
        .where(UserSession.refresh_token_hash == token_digest)
        .with_for_update()
    ).scalar_one_or_none()

    if session is not None and session.revoked_at is None:
        session.revoked_at = datetime.now(timezone.utc)
        db.commit()
        logger.info("Logged out session_id=%s user_id=%s", session.id, session.user_id)


def logout_all_sessions(db: Session, *, user_id: uuid.UUID) -> int:
    """Revoke all active sessions belonging to a user."""
    now = datetime.now(timezone.utc)
    revoked_count = _revoke_all_user_sessions(db, user_id=user_id, now=now)
    db.commit()
    logger.info("Logged out all sessions for user_id=%s count=%s", user_id, revoked_count)
    return revoked_count


def request_password_reset(
    db: Session,
    *,
    email: str,
    email_service: EmailService,
) -> None:
    """Create and send a password-reset token if an eligible active account exists."""
    normalized_email = normalize_email(email)
    user = db.execute(
        select(User).where(
            func.lower(User.email) == normalized_email,
            User.is_active.is_(True),
            User.deleted_at.is_(None),
            User.email_verified_at.is_not(None),
        )
    ).scalar_one_or_none()

    if user is None:
        return

    now = datetime.now(timezone.utc)
    _invalidate_outstanding_tokens(
        db,
        user_id=user.id,
        purpose=PASSWORD_RESET_PURPOSE,
        now=now,
    )
    raw_token = _create_account_token(
        db,
        user_id=user.id,
        purpose=PASSWORD_RESET_PURPOSE,
        expires_delta=timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES),
    )
    db.flush()

    try:
        email_service.send_password_reset_email(
            to_email=user.email,
            token=raw_token,
            full_name=user.full_name,
        )
    except Exception:
        db.rollback()
        raise

    db.commit()
    logger.info("Issued password reset token for user_id=%s", user.id)


def reset_password_with_token(
    db: Session,
    *,
    token: str,
    new_password: str,
) -> None:
    """Reset a user's password, consume reset tokens, and revoke all active sessions."""
    try:
        validate_password_policy(new_password)
    except ValueError as exc:
        raise AppException(
            str(exc),
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="weak_password",
        ) from exc

    now = datetime.now(timezone.utc)
    token_digest = hash_token(token)

    token_row = db.execute(
        select(AccountToken)
        .where(AccountToken.token_hash == token_digest)
        .with_for_update()
    ).scalar_one_or_none()

    if (
        token_row is None
        or token_row.purpose != PASSWORD_RESET_PURPOSE
        or token_row.consumed_at is not None
        or token_row.expires_at <= now
    ):
        raise AppException(
            "Invalid or expired password reset token",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_reset_token",
        )

    user = db.execute(
        select(User).where(User.id == token_row.user_id).with_for_update()
    ).scalar_one_or_none()

    if user is None or not user.is_active or user.deleted_at is not None:
        raise AppException(
            "Invalid or expired password reset token",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_reset_token",
        )

    user.password_hash = hash_password(new_password)
    token_row.consumed_at = now
    _invalidate_outstanding_tokens(
        db,
        user_id=user.id,
        purpose=PASSWORD_RESET_PURPOSE,
        now=now,
    )
    revoked_count = _revoke_all_user_sessions(db, user_id=user.id, now=now)
    db.commit()
    logger.info(
        "Completed password reset for user_id=%s revoked_sessions=%s",
        user.id,
        revoked_count,
    )


    db.commit()
    logger.info("Resent verification email for user_id=%s", user.id)
