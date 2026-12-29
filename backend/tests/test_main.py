from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root_endpoint() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "DB Analyst Copilot API is running",
    }
    assert "X-Request-ID" in response.headers


def test_openapi_and_swagger_docs() -> None:
    openapi_response = client.get("/openapi.json")
    assert openapi_response.status_code == 200
    spec = openapi_response.json()
    assert spec["info"]["title"] == "DB Analyst Copilot"
    assert spec["info"]["version"] == "1.0.0"
    assert "/health" in spec["paths"]
    assert "/health/ready" in spec["paths"]

    docs_response = client.get("/docs")
    assert docs_response.status_code == 200
