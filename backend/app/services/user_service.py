from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.account_token import AccountToken
from app.models.user import User
from app.models.user_session import UserSession

logger = get_logger(__name__)


def update_current_user_profile(
    db: Session,
    *,
    user: User,
    full_name: str | None,
) -> User:
    """Update allowed user-mutable profile fields only."""
    user.full_name = full_name
    db.commit()
    db.refresh(user)
    logger.info("Updated profile for user_id=%s", user.id)
    return user


def deactivate_current_user(db: Session, *, user: User) -> None:
    """Soft-deactivate the user account and revoke all active sessions and tokens."""
    now = datetime.now(timezone.utc)
    user.is_active = False
    user.deleted_at = now

    db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    db.execute(
        update(AccountToken)
        .where(
            AccountToken.user_id == user.id,
            AccountToken.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )

    db.commit()
    logger.info("Deactivated account user_id=%s", user.id)
