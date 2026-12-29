from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel
from sqlalchemy.exc import OperationalError

from app.core.exceptions import AppException, register_exception_handlers
from app.main import app


def _build_exception_test_app() -> FastAPI:
    test_app = FastAPI(debug=True)
    register_exception_handlers(test_app)

    class SamplePayload(BaseModel):
        password: str
        count: int

    @test_app.get("/app-error")
    def raise_app_error() -> None:
        raise AppException(
            "Invalid state",
            status_code=409,
            code="conflict_state",
            details={"field": "status"},
        )

    @test_app.post("/validate")
    def validate_payload(payload: SamplePayload) -> dict[str, int]:
        return {"count": payload.count}

    @test_app.get("/db-error")
    def raise_db_error() -> None:
        raise OperationalError(
            "SELECT 1",
            {},
            Exception("postgresql+psycopg://app_user:top_secret@localhost:5434/db"),
        )

    @test_app.get("/boom")
    def raise_unhandled() -> None:
        raise RuntimeError("internal secret details: key=xyz")

    return test_app


def test_not_found_uses_standard_error_format() -> None:
    client = TestClient(app)
    response = client.get("/nonexistent-endpoint-12345")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "not_found"
    assert isinstance(body["error"]["message"], str)
    assert "request_id" in body["error"]


def test_app_exception_handler() -> None:
    client = TestClient(_build_exception_test_app())
    response = client.get("/app-error")

    assert response.status_code == 409
    assert response.json() == {
        "error": {
            "code": "conflict_state",
            "message": "Invalid state",
            "details": {"field": "status"},
        }
    }


def test_validation_error_omits_raw_sensitive_inputs() -> None:
    client = TestClient(_build_exception_test_app())
    response = client.post(
        "/validate",
        json={"password": "my_secret_password", "count": "not-an-int"},
    )

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert len(body["error"]["details"]) == 1
    assert body["error"]["details"][0]["loc"] == ["body", "count"]
    assert "my_secret_password" not in response.text


def test_database_and_unhandled_exceptions_hide_internal_details() -> None:
    client = TestClient(_build_exception_test_app(), raise_server_exceptions=False)

    db_resp = client.get("/db-error")
    assert db_resp.status_code == 500
    assert db_resp.json() == {
        "error": {
            "code": "database_error",
            "message": "A database error occurred",
        }
    }
    assert "top_secret" not in db_resp.text

    boom_resp = client.get("/boom")
    assert boom_resp.status_code == 500
    assert boom_resp.json() == {
        "error": {
            "code": "internal_server_error",
            "message": "An unexpected error occurred",
        }
    }
    assert "Traceback" not in boom_resp.text
    assert "key=xyz" not in boom_resp.text


def test_main_app_unhandled_exception_includes_request_id() -> None:
    from fastapi import APIRouter

    # Verify request_id propagation without modifying existing app routes permanently
    temp_router = APIRouter()

    @temp_router.get("/__test-boom")
    def _boom() -> None:
        raise RuntimeError("secret=123")

    app.include_router(temp_router)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/__test-boom")
        assert resp.status_code == 500
        body = resp.json()
        assert body["error"]["code"] == "internal_server_error"
        assert "request_id" in body["error"]
        assert resp.headers.get("X-Request-ID") == body["error"]["request_id"]
        assert "secret=123" not in resp.text
    finally:
        app.router.routes = [
            r for r in app.router.routes if getattr(r, "path", None) != "/__test-boom"
        ]
