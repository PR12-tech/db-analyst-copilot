from fastapi import APIRouter, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.logging import get_logger
from app.db.session import check_database_health
from app.schemas.health import LivenessResponse, ReadinessResponse

logger = get_logger(__name__)

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=LivenessResponse,
    status_code=status.HTTP_200_OK,
    summary="Liveness check",
)
def liveness_check() -> LivenessResponse:
    """Confirm the API process is alive."""
    return LivenessResponse(
        status="ok",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
    )


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse},
    },
    summary="Application database readiness check",
)
def readiness_check() -> ReadinessResponse | JSONResponse:
    """Verify connectivity to the application PostgreSQL database."""
    try:
        check_database_health()
    except (SQLAlchemyError, OSError) as exc:
        logger.warning(
            "Readiness check failed: application database unavailable (%s)",
            exc.__class__.__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=ReadinessResponse(
                status="unready",
                database="unavailable",
            ).model_dump(),
        )

    return ReadinessResponse(
        status="ready",
        database="connected",
    )
