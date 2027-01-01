from collections.abc import Generator

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from app.core.rate_limit import limiter
from app.db.session import engine, get_db
from app.main import app
from app.services.email_service import InMemoryEmailService, get_email_service


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> Generator[None, None, None]:
    """Reset process-local slowapi counters between tests."""
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Run each DB test inside an isolated outer transaction with savepoint support."""
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(
        bind=connection,
        autoflush=False,
        autocommit=False,
        join_transaction_mode="create_savepoint",
    )
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def email_outbox() -> InMemoryEmailService:
    """Capture outbound emails in memory without any SMTP network calls."""
    return InMemoryEmailService()


@pytest.fixture()
def api_client(
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> Generator[TestClient, None, None]:
    """Provide a TestClient wired to the isolated transaction and fake email transport."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    def _override_get_email_service() -> InMemoryEmailService:
        return email_outbox

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_email_service] = _override_get_email_service
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_email_service, None)
