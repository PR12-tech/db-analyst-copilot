from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_verified_user, verify_csrf_for_cookie_request
from app.core.config import settings
from app.core.exceptions import AppException
from app.core.rate_limit import limiter
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    ResetPasswordRequest,
    TokenResponse,
    VerifyEmailRequest,
)
from app.schemas.user import UserResponse
from app.services import auth_service
from app.services.email_service import EmailService, get_email_service

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


def _set_refresh_cookie(response: Response, raw_refresh_token: str) -> None:
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path=settings.REFRESH_COOKIE_PATH,
        domain=settings.REFRESH_COOKIE_DOMAIN,
        secure=settings.REFRESH_COOKIE_SECURE,
        httponly=True,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        domain=settings.REFRESH_COOKIE_DOMAIN,
        secure=settings.REFRESH_COOKIE_SECURE,
        httponly=True,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
@limiter.limit("5/minute")
def register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
) -> RegisterResponse:
    """Create an unverified user account and send a verification email."""
    user = auth_service.register_user(
        db,
        email=payload.email,
        password=payload.password,
        full_name=payload.full_name,
        email_service=email_service,
    )
    return RegisterResponse(
        message="Registration successful. Please verify your email address before logging in.",
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify email address",
)
@limiter.limit("10/minute")
def verify_email(
    request: Request,
    payload: VerifyEmailRequest,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Verify a user's email address using a one-time verification token."""
    auth_service.verify_email_token(db, token=payload.token)
    return MessageResponse(message="Email address verified successfully.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Resend verification email",
)
@limiter.limit("3/minute")
def resend_verification(
    request: Request,
    payload: ResendVerificationRequest,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
) -> MessageResponse:
    """Send a fresh verification email if an unverified active account exists."""
    auth_service.resend_verification_email(
        db,
        email=payload.email,
        email_service=email_service,
    )
    return MessageResponse(
        message="If an unverified account exists for that email, a verification email has been sent."
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user and issue tokens",
)
@limiter.limit("10/minute")
def login(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate a verified user, issue an access JWT, and set an HttpOnly refresh cookie."""
    user, _session, access_token, raw_refresh_token = auth_service.login_user(
        db,
        email=payload.email,
        password=payload.password,
    )
    _set_refresh_cookie(response, raw_refresh_token)
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_csrf_for_cookie_request)],
    summary="Rotate refresh token and issue a new access token",
)
@limiter.limit("30/minute")
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Rotate the HttpOnly refresh cookie token and return a new access JWT."""
    raw_refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw_refresh_token:
        _clear_refresh_cookie(response)
        raise AppException(
            "Refresh token cookie is missing",
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="missing_refresh_token",
            headers=dict(response.headers),
        )

    try:
        user, _session, access_token, new_raw_refresh = auth_service.refresh_user_session(
            db,
            raw_refresh_token=raw_refresh_token,
        )
    except AppException as exc:
        _clear_refresh_cookie(response)
        set_cookie = response.headers.get("set-cookie")
        if set_cookie:
            exc.headers = {**(exc.headers or {}), "Set-Cookie": set_cookie}
        raise exc

    _set_refresh_cookie(response, new_raw_refresh)
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_csrf_for_cookie_request)],
    summary="Revoke current session and clear refresh cookie",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke the current refresh session and clear the refresh cookie."""
    raw_refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    auth_service.logout_session(db, raw_refresh_token=raw_refresh_token)
    _clear_refresh_cookie(response)
    return MessageResponse(message="Logged out successfully.")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke all active sessions for the authenticated user",
)
def logout_all(
    response: Response,
    current_user: User = Depends(get_current_verified_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke every active session belonging to the authenticated user."""
    auth_service.logout_all_sessions(db, user_id=current_user.id)
    _clear_refresh_cookie(response)
    return MessageResponse(message="All active sessions have been revoked.")


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Request a password reset email",
)
@limiter.limit("3/minute")
def forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
) -> MessageResponse:
    """Issue a password-reset email for eligible accounts with generic response."""
    auth_service.request_password_reset(
        db,
        email=payload.email,
        email_service=email_service,
    )
    return MessageResponse(
        message="If an eligible account exists for that email, a password reset link has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Reset password with a one-time reset token",
)
@limiter.limit("5/minute")
def reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Reset user password, consume outstanding reset tokens, and revoke sessions."""
    auth_service.reset_password_with_token(
        db,
        token=payload.token,
        new_password=payload.new_password,
    )
    return MessageResponse(
        message="Password has been reset successfully. Please log in with your new password."
    )
