from dataclasses import dataclass
from email.message import EmailMessage as MimeEmailMessage
from email.utils import formataddr
import smtplib
from typing import Protocol
from urllib.parse import quote

from fastapi import status

from app.core.config import Settings, settings
from app.core.exceptions import AppException
from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True)
class EmailPayload:
    to_email: str
    subject: str
    text_body: str
    html_body: str
    # Stored only for in-memory test assertions; never logged or sent by SMTP headers.
    debug_token: str | None = None


class EmailService(Protocol):
    def send_verification_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None: ...

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None: ...


class BaseEmailService:
    """Shared template rendering for verification and password-reset emails."""

    def __init__(self, app_settings: Settings) -> None:
        self._settings = app_settings

    def _build_verification_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> EmailPayload:
        greeting = f"Hi {full_name}," if full_name else "Hello,"
        verification_url = (
            f"{self._settings.FRONTEND_BASE_URL}/verify-email?token={quote(token, safe='')}"
        )
        expiry_hours = self._settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS

        subject = f"Verify your {self._settings.APP_NAME} email address"
        text_body = (
            f"{greeting}\n\n"
            f"Please verify your email address for {self._settings.APP_NAME} by opening:\n"
            f"{verification_url}\n\n"
            f"This link expires in {expiry_hours} hours.\n"
            "If you did not create an account, you can ignore this message.\n"
        )
        html_body = (
            f"<p>{greeting}</p>"
            f"<p>Please verify your email address for <strong>{self._settings.APP_NAME}</strong>:</p>"
            f'<p><a href="{verification_url}">Verify Email Address</a></p>'
            f"<p>This link expires in {expiry_hours} hours.</p>"
            "<p>If you did not create an account, you can ignore this message.</p>"
        )
        return EmailPayload(
            to_email=to_email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            debug_token=token,
        )

    def _build_password_reset_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> EmailPayload:
        greeting = f"Hi {full_name}," if full_name else "Hello,"
        reset_url = (
            f"{self._settings.FRONTEND_BASE_URL}/reset-password?token={quote(token, safe='')}"
        )
        expiry_minutes = self._settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES

        subject = f"Reset your {self._settings.APP_NAME} password"
        text_body = (
            f"{greeting}\n\n"
            f"A password reset was requested for your {self._settings.APP_NAME} account.\n"
            f"Open the link below to set a new password:\n"
            f"{reset_url}\n\n"
            f"This link expires in {expiry_minutes} minutes.\n"
            "If you did not request a password reset, you can ignore this message.\n"
        )
        html_body = (
            f"<p>{greeting}</p>"
            f"<p>A password reset was requested for your <strong>{self._settings.APP_NAME}</strong> account.</p>"
            f'<p><a href="{reset_url}">Reset Password</a></p>'
            f"<p>This link expires in {expiry_minutes} minutes.</p>"
            "<p>If you did not request a password reset, you can ignore this message.</p>"
        )
        return EmailPayload(
            to_email=to_email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            debug_token=token,
        )


class SmtpEmailService(BaseEmailService):
    """SMTP email sender supporting local Mailpit and production TLS/STARTTLS."""

    def send_verification_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None:
        payload = self._build_verification_email(
            to_email=to_email,
            token=token,
            full_name=full_name,
        )
        self._send(payload, template_name="email_verification")

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None:
        payload = self._build_password_reset_email(
            to_email=to_email,
            token=token,
            full_name=full_name,
        )
        self._send(payload, template_name="password_reset")

    def _send(self, payload: EmailPayload, *, template_name: str) -> None:
        if not self._settings.EMAIL_ENABLED:
            logger.info("Email delivery disabled; skipped template=%s", template_name)
            return

        message = MimeEmailMessage()
        message["Subject"] = payload.subject
        message["From"] = formataddr(
            (self._settings.EMAIL_FROM_NAME, self._settings.EMAIL_FROM_ADDRESS)
        )
        message["To"] = payload.to_email
        message.set_content(payload.text_body)
        message.add_alternative(payload.html_body, subtype="html")

        try:
            if self._settings.SMTP_USE_TLS:
                with smtplib.SMTP_SSL(
                    self._settings.SMTP_HOST,
                    self._settings.SMTP_PORT,
                    timeout=self._settings.SMTP_TIMEOUT_SECONDS,
                ) as server:
                    self._authenticate_and_send(server, message)
            else:
                with smtplib.SMTP(
                    self._settings.SMTP_HOST,
                    self._settings.SMTP_PORT,
                    timeout=self._settings.SMTP_TIMEOUT_SECONDS,
                ) as server:
                    if self._settings.SMTP_STARTTLS:
                        server.starttls()
                    self._authenticate_and_send(server, message)
        except (smtplib.SMTPException, OSError) as exc:
            logger.error(
                "Email delivery failed template=%s error=%s",
                template_name,
                exc.__class__.__name__,
            )
            raise AppException(
                "Unable to deliver email at this time",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                code="email_delivery_failed",
            ) from exc

        logger.info("Email delivered template=%s", template_name)

    def _authenticate_and_send(
        self,
        server: smtplib.SMTP,
        message: MimeEmailMessage,
    ) -> None:
        if self._settings.SMTP_USERNAME and self._settings.SMTP_PASSWORD:
            server.login(self._settings.SMTP_USERNAME, self._settings.SMTP_PASSWORD)
        server.send_message(message)


class InMemoryEmailService(BaseEmailService):
    """Test-only email transport that captures messages without network I/O."""

    def __init__(self, app_settings: Settings = settings) -> None:
        super().__init__(app_settings)
        self.sent_messages: list[EmailPayload] = []

    def send_verification_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None:
        self.sent_messages.append(
            self._build_verification_email(
                to_email=to_email,
                token=token,
                full_name=full_name,
            )
        )

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        token: str,
        full_name: str | None = None,
    ) -> None:
        self.sent_messages.append(
            self._build_password_reset_email(
                to_email=to_email,
                token=token,
                full_name=full_name,
            )
        )


def get_email_service() -> EmailService:
    """Provide the configured email delivery service."""
    return SmtpEmailService(settings)
