from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger

logger = get_logger(__name__)

_HTTP_STATUS_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    422: "validation_error",
    429: "rate_limit_exceeded",
    500: "internal_server_error",
    503: "service_unavailable",
}


class AppException(Exception):
    """Base application error for controlled HTTP error responses."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        code: str = "application_error",
        details: Any | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details
        self.headers = headers


def _build_error_payload(
    request: Request,
    *,
    code: str,
    message: str,
    details: Any | None = None,
) -> dict[str, Any]:
    error_body: dict[str, Any] = {
        "code": code,
        "message": message,
    }
    if details is not None:
        error_body["details"] = details
    request_id = getattr(request.state, "request_id", None)
    if request_id:
        error_body["request_id"] = request_id
    return {"error": error_body}


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized exception handlers on the FastAPI application."""

    @app.exception_handler(AppException)
    async def handle_app_exception(
        request: Request,
        exc: AppException,
    ) -> JSONResponse:
        logger.warning(
            "Application error code=%s status=%s path=%s",
            exc.code,
            exc.status_code,
            request.url.path,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=_build_error_payload(
                request,
                code=exc.code,
                message=exc.message,
                details=exc.details,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RateLimitExceeded)
    async def handle_rate_limit_exception(
        request: Request,
        exc: RateLimitExceeded,
    ) -> JSONResponse:
        logger.warning(
            "Rate limit exceeded on %s %s",
            request.method,
            request.url.path,
        )
        headers = getattr(exc, "headers", None) or {}
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content=_build_error_payload(
                request,
                code="rate_limit_exceeded",
                message="Too many requests. Please try again later.",
            ),
            headers=headers,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        code = _HTTP_STATUS_CODES.get(exc.status_code, "http_error")
        if exc.status_code >= 500:
            message = "An internal server error occurred"
        elif isinstance(exc.detail, str):
            message = exc.detail
        else:
            message = "Request failed"
        return JSONResponse(
            status_code=exc.status_code,
            content=_build_error_payload(
                request,
                code=code,
                message=message,
            ),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_exception(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_build_error_payload(
                request,
                code="validation_error",
                message="Request validation failed",
                details=sanitized_errors,
            ),
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_database_exception(
        request: Request,
        exc: SQLAlchemyError,
    ) -> JSONResponse:
        logger.error(
            "Database error (%s) on %s %s",
            exc.__class__.__name__,
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_build_error_payload(
                request,
                code="database_error",
                message="A database error occurred",
            ),
        )

    async def handle_unexpected_exception(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.error(
            "Unhandled error (%s) on %s %s",
            exc.__class__.__name__,
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_build_error_payload(
                request,
                code="internal_server_error",
                message="An unexpected error occurred",
            ),
        )

    app.add_exception_handler(Exception, handle_unexpected_exception)

    @app.middleware("http")
    async def catch_unhandled_exceptions_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # Ensure unhandled exceptions return JSON instead of Starlette debug tracebacks.
        try:
            return await call_next(request)
        except Exception as exc:
            return await handle_unexpected_exception(request, exc)
