import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import ensure_user_owns_resource
from app.core.config import settings
from app.core.exceptions import AppException
from app.models.conversation import Conversation
from app.models.database_connection import DatabaseConnection
from app.models.user import User
from app.models.user_session import UserSession
from app.services.email_service import InMemoryEmailService

VALID_PASSWORD = "correct horse battery staple"
CSRF_HEADERS = {
    "Origin": "http://localhost:3000",
    settings.CSRF_HEADER_NAME: settings.CSRF_HEADER_VALUE,
}


def _create_verified_logged_in_user(
    api_client: TestClient,
    email_outbox: InMemoryEmailService,
    *,
    email: str,
    full_name: str = "Analyst One",
) -> tuple[str, str]:
    reg = api_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": VALID_PASSWORD, "full_name": full_name},
    )
    assert reg.status_code == 201
    token = email_outbox.sent_messages[-1].debug_token
    assert token is not None
    assert api_client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200

    login = api_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": VALID_PASSWORD},
    )
    assert login.status_code == 200
    return reg.json()["user"]["id"], login.json()["access_token"]


def test_users_me_requires_valid_bearer_auth(api_client: TestClient) -> None:
    no_auth = api_client.get("/api/v1/users/me")
    assert no_auth.status_code == 401
    assert no_auth.json()["error"]["code"] == "not_authenticated"

    bad_auth = api_client.get(
        "/api/v1/users/me",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )
    assert bad_auth.status_code == 401
    assert bad_auth.json()["error"]["code"] == "invalid_token"


def test_get_and_patch_user_profile(
    api_client: TestClient,
    email_outbox: InMemoryEmailService,
) -> None:
    user_id, access_token = _create_verified_logged_in_user(
        api_client,
        email_outbox,
        email="profile@example.com",
        full_name="Initial Name",
    )
    headers = {"Authorization": f"Bearer {access_token}"}

    me = api_client.get("/api/v1/users/me", headers=headers)
    assert me.status_code == 200
    body = me.json()
    assert body["id"] == user_id
    assert body["email"] == "profile@example.com"
    assert body["full_name"] == "Initial Name"
    assert body["is_active"] is True
    assert body["email_verified_at"] is not None
    assert "password_hash" not in me.text

    updated = api_client.patch(
        "/api/v1/users/me",
        headers=headers,
        json={"full_name": "  Updated Analyst  "},
    )
    assert updated.status_code == 200
    assert updated.json()["full_name"] == "Updated Analyst"


@pytest.mark.parametrize(
    "forbidden_payload",
    [
        {"is_active": False},
        {"deleted_at": "2026-01-01T00:00:00Z"},
        {"email_verified_at": "2026-01-01T00:00:00Z"},
        {"password_hash": "tampered"},
        {"email": "new@example.com"},
        {"id": str(uuid.uuid4())},
    ],
)
def test_patch_me_rejects_privilege_and_identity_fields(
    api_client: TestClient,
    email_outbox: InMemoryEmailService,
    forbidden_payload: dict,
) -> None:
    _, access_token = _create_verified_logged_in_user(
        api_client,
        email_outbox,
        email=f"priv-{uuid.uuid4()}@example.com",
    )
    resp = api_client.patch(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json=forbidden_payload,
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "validation_error"


def test_delete_me_soft_deactivates_revokes_sessions_and_preserves_records(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    user_id_str, access_token = _create_verified_logged_in_user(
        api_client,
        email_outbox,
        email="deactivate@example.com",
    )
    user_id = uuid.UUID(user_id_str)
    headers = {"Authorization": f"Bearer {access_token}"}

    # Create historical domain records owned by this user
    conn = DatabaseConnection(
        user_id=user_id,
        name="User Warehouse",
        db_type="postgresql",
        host="localhost",
        port=5432,
        database_name="analytics",
        username="reader",
    )
    db_session.add(conn)
    db_session.flush()
    conv = Conversation(
        user_id=user_id,
        connection_id=conn.id,
        title="Saved Analysis",
    )
    db_session.add(conv)
    db_session.flush()

    delete_resp = api_client.delete("/api/v1/users/me", headers=headers)
    assert delete_resp.status_code == 200
    assert "max-age=0" in delete_resp.headers.get("set-cookie", "").lower()

    db_session.expire_all()
    user = db_session.execute(select(User).where(User.id == user_id)).scalar_one()
    assert user.is_active is False
    assert user.deleted_at is not None

    # All sessions revoked
    sessions = db_session.execute(
        select(UserSession).where(UserSession.user_id == user_id)
    ).scalars().all()
    assert len(sessions) >= 1
    assert all(s.revoked_at is not None for s in sessions)

    # Historical records remain preserved
    assert db_session.get(DatabaseConnection, conn.id) is not None
    assert db_session.get(Conversation, conv.id) is not None

    # Access token, refresh token, and login are all blocked after deactivation
    assert api_client.get("/api/v1/users/me", headers=headers).status_code == 401
    assert api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS).status_code == 401
    assert (
        api_client.post(
            "/api/v1/auth/login",
            json={"email": "deactivate@example.com", "password": VALID_PASSWORD},
        ).status_code
        == 401
    )


def test_cross_user_isolation_and_ownership_helper(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    user_a_id_str, token_a = _create_verified_logged_in_user(
        api_client,
        email_outbox,
        email="owner-a@example.com",
        full_name="Owner A",
    )
    user_b_id_str, token_b = _create_verified_logged_in_user(
        api_client,
        email_outbox,
        email="owner-b@example.com",
        full_name="Owner B",
    )

    me_a = api_client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    me_b = api_client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert me_a.status_code == 200 and me_a.json()["id"] == user_a_id_str
    assert me_b.status_code == 200 and me_b.json()["id"] == user_b_id_str

    user_a = db_session.get(User, uuid.UUID(user_a_id_str))
    user_b = db_session.get(User, uuid.UUID(user_b_id_str))
    assert user_a is not None and user_b is not None

    ensure_user_owns_resource(user_a.id, user_a)
    with pytest.raises(AppException) as exc_info:
        ensure_user_owns_resource(user_b.id, user_a)
    assert exc_info.value.status_code == 404
