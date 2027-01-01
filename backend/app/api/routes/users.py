from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_verified_user
from app.core.config import settings
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import MessageResponse
from app.schemas.user import UserResponse, UserUpdateRequest
from app.services import user_service

router = APIRouter(prefix="/api/v1/users", tags=["Users"])


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve current user profile",
)
def get_me(
    current_user: User = Depends(get_current_verified_user),
) -> UserResponse:
    """Return safe profile details for the authenticated user."""
    return UserResponse.model_validate(current_user)


@router.patch(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Update current user profile",
)
def patch_me(
    payload: UserUpdateRequest,
    current_user: User = Depends(get_current_verified_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Update allowed profile fields for the authenticated user."""
    updated = user_service.update_current_user_profile(
        db,
        user=current_user,
        full_name=payload.full_name,
    )
    return UserResponse.model_validate(updated)


@router.delete(
    "/me",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Soft-deactivate current user account",
)
def delete_me(
    response: Response,
    current_user: User = Depends(get_current_verified_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Soft-deactivate the authenticated user, revoke sessions, and clear refresh cookie."""
    user_service.deactivate_current_user(db, user=current_user)
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        domain=settings.REFRESH_COOKIE_DOMAIN,
        secure=settings.REFRESH_COOKIE_SECURE,
        httponly=True,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )
    return MessageResponse(message="Account deactivated successfully.")
