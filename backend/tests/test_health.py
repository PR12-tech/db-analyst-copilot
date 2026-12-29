from fastapi.testclient import TestClient
from pytest import MonkeyPatch
from sqlalchemy.exc import OperationalError

from app.api.routes import health as health_routes
from app.main import app

client = TestClient(app)


def test_liveness_endpoint() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "DB Analyst Copilot"
    assert payload["version"] == "1.0.0"
    assert "environment" in payload
    assert "APP_DATABASE_URL" not in str(payload)


def test_readiness_endpoint_healthy() -> None:
    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "database": "connected",
    }


def test_readiness_endpoint_unavailable_does_not_leak_credentials(
    monkeypatch: MonkeyPatch,
) -> None:
    def failing_health_check() -> bool:
        raise OperationalError(
            "SELECT 1",
            {},
            Exception("postgresql+psycopg://app_user:secret_pass@localhost:5434/db_analyst_app"),
        )

    monkeypatch.setattr(health_routes, "check_database_health", failing_health_check)

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "unready",
        "database": "unavailable",
    }
    assert "secret_pass" not in response.text
    assert "5434" not in response.text
