from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password, hash_token
from app.db.session import SessionLocal
from app.main import app
from app.models.account_token import AccountToken
from app.models.user import User
from app.models.user_session import UserSession
from app.services.email_service import InMemoryEmailService

VALID_PASSWORD = "correct horse battery staple"
CSRF_HEADERS = {
    "Origin": "http://localhost:3000",
    settings.CSRF_HEADER_NAME: settings.CSRF_HEADER_VALUE,
}


def _register_and_verify(
    api_client: TestClient,
    email_outbox: InMemoryEmailService,
    *,
    email: str,
    password: str = VALID_PASSWORD,
    full_name: str = "Test Analyst",
) -> dict:
    reg = api_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert reg.status_code == 201
    token = email_outbox.sent_messages[-1].debug_token
    assert token is not None
    ver = api_client.post("/api/v1/auth/verify-email", json={"token": token})
    assert ver.status_code == 200
    return reg.json()["user"]


def test_register_success_normalizes_email_hashes_password_and_sends_token(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    response = api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "  New.Analyst@Example.COM ",
            "password": VALID_PASSWORD,
            "full_name": "  Ada Lovelace  ",
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["user"]["email"] == "new.analyst@example.com"
    assert body["user"]["full_name"] == "Ada Lovelace"
    assert body["user"]["is_active"] is True
    assert body["user"]["email_verified_at"] is None
    assert "password_hash" not in response.text
    assert VALID_PASSWORD not in response.text

    user = db_session.execute(
        select(User).where(User.email == "new.analyst@example.com")
    ).scalar_one()
    assert user.password_hash != VALID_PASSWORD
    assert user.password_hash.startswith("$argon2id$")

    assert len(email_outbox.sent_messages) == 1
    sent = email_outbox.sent_messages[0]
    assert sent.to_email == "new.analyst@example.com"
    assert sent.debug_token is not None

    token_row = db_session.execute(
        select(AccountToken).where(AccountToken.user_id == user.id)
    ).scalar_one()
    assert token_row.purpose == "email_verification"
    assert token_row.token_hash == hash_token(sent.debug_token)
    assert token_row.token_hash != sent.debug_token


def test_register_rejects_invalid_email_and_weak_password(
    api_client: TestClient,
) -> None:
    bad_email_resp = api_client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": VALID_PASSWORD},
    )
    assert bad_email_resp.status_code == 422
    assert bad_email_resp.json()["error"]["code"] == "validation_error"

    weak_pw_resp = api_client.post(
        "/api/v1/auth/register",
        json={"email": "user@example.com", "password": "too-short"},
    )
    assert weak_pw_resp.status_code == 422
    assert "too-short" not in weak_pw_resp.text


def test_register_rejects_duplicate_and_inactive_deleted_emails(
    api_client: TestClient,
    db_session: Session,
) -> None:
    first = api_client.post(
        "/api/v1/auth/register",
        json={"email": "dupe@example.com", "password": VALID_PASSWORD},
    )
    assert first.status_code == 201

    duplicate = api_client.post(
        "/api/v1/auth/register",
        json={"email": "DUPE@example.com", "password": VALID_PASSWORD},
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "email_already_registered"

    # Inactive / soft-deleted user's email must still be rejected explicitly
    inactive_user = User(
        email="deactivated@example.com",
        password_hash=hash_password(VALID_PASSWORD),
        is_active=False,
        deleted_at=datetime.now(timezone.utc),
    )
    db_session.add(inactive_user)
    db_session.flush()

    collision = api_client.post(
        "/api/v1/auth/register",
        json={"email": "deactivated@example.com", "password": VALID_PASSWORD},
    )
    assert collision.status_code == 409
    assert collision.json()["error"]["code"] == "email_already_registered"


def test_verify_email_valid_reused_expired_wrong_purpose_and_resend(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    reg = api_client.post(
        "/api/v1/auth/register",
        json={"email": "verifyme@example.com", "password": VALID_PASSWORD},
    )
    assert reg.status_code == 201
    first_token = email_outbox.sent_messages[0].debug_token
    assert first_token is not None

    # Resend invalidates the first token and issues a second token
    resend_resp = api_client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "verifyme@example.com"},
    )
    assert resend_resp.status_code == 200
    assert len(email_outbox.sent_messages) == 2
    second_token = email_outbox.sent_messages[1].debug_token
    assert second_token is not None
    assert second_token != first_token

    # First token is now invalidated
    stale_resp = api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": first_token},
    )
    assert stale_resp.status_code == 400

    # Wrong token string fails
    invalid_resp = api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": "completely-invalid-token"},
    )
    assert invalid_resp.status_code == 400

    # Valid second token verifies account
    verify_resp = api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": second_token},
    )
    assert verify_resp.status_code == 200

    user = db_session.execute(
        select(User).where(User.email == "verifyme@example.com")
    ).scalar_one()
    assert user.email_verified_at is not None

    # Reusing the same token fails
    reused_resp = api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": second_token},
    )
    assert reused_resp.status_code == 400

    # Nonexistent email resend returns the same generic 200 response
    nonexistent_resend = api_client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "nobody@example.com"},
    )
    assert nonexistent_resend.status_code == 200
    assert nonexistent_resend.json() == resend_resp.json()
    assert len(email_outbox.sent_messages) == 2


def test_verify_email_rejects_expired_and_wrong_purpose_tokens(
    api_client: TestClient,
    db_session: Session,
) -> None:
    user = User(
        email="tokencheck@example.com",
        password_hash=hash_password(VALID_PASSWORD),
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()

    expired_raw = "expired-raw-token"
    reset_raw = "reset-purpose-raw-token"
    db_session.add_all(
        [
            AccountToken(
                user_id=user.id,
                purpose="email_verification",
                token_hash=hash_token(expired_raw),
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            ),
            AccountToken(
                user_id=user.id,
                purpose="password_reset",
                token_hash=hash_token(reset_raw),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
            ),
        ]
    )
    db_session.flush()

    exp_resp = api_client.post("/api/v1/auth/verify-email", json={"token": expired_raw})
    assert exp_resp.status_code == 400

    wrong_purpose_resp = api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": reset_raw},
    )
    assert wrong_purpose_resp.status_code == 400


def test_resend_verification_rate_limit_returns_429(api_client: TestClient) -> None:
    for _ in range(3):
        resp = api_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "ratelimit@example.com"},
        )
        assert resp.status_code == 200

    limited = api_client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "ratelimit@example.com"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limit_exceeded"


def test_login_requires_verified_active_non_deleted_user_and_sets_cookie(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    # Unverified login rejected
    api_client.post(
        "/api/v1/auth/register",
        json={"email": "loginuser@example.com", "password": VALID_PASSWORD},
    )
    unverified_login = api_client.post(
        "/api/v1/auth/login",
        json={"email": "loginuser@example.com", "password": VALID_PASSWORD},
    )
    assert unverified_login.status_code == 403
    assert unverified_login.json()["error"]["code"] == "email_not_verified"

    # Verify user
    token = email_outbox.sent_messages[-1].debug_token
    assert token is not None
    assert api_client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200

    # Invalid password rejected with generic message
    bad_pw = api_client.post(
        "/api/v1/auth/login",
        json={"email": "loginuser@example.com", "password": "wrong password 123"},
    )
    assert bad_pw.status_code == 401
    assert bad_pw.json()["error"]["code"] == "invalid_credentials"

    # Valid login issues access JWT and HttpOnly refresh cookie (never in JSON body)
    ok = api_client.post(
        "/api/v1/auth/login",
        json={"email": "LOGINUSER@example.com", "password": VALID_PASSWORD},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert "access_token" in body
    assert body["token_type"] == "bearer"
    assert "refresh_token" not in body
    assert settings.REFRESH_COOKIE_NAME in ok.cookies

    set_cookie_header = ok.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_header
    assert f"path={settings.REFRESH_COOKIE_PATH.lower()}" in set_cookie_header

    user = db_session.execute(
        select(User).where(User.email == "loginuser@example.com")
    ).scalar_one()
    assert user.last_login_at is not None

    session = db_session.execute(
        select(UserSession).where(UserSession.user_id == user.id)
    ).scalar_one()
    raw_cookie_val = ok.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert raw_cookie_val is not None
    assert session.refresh_token_hash == hash_token(raw_cookie_val)
    assert session.refresh_token_hash != raw_cookie_val


def test_login_rejects_inactive_and_deleted_accounts(
    api_client: TestClient,
    db_session: Session,
) -> None:
    inactive = User(
        email="inactive@example.com",
        password_hash=hash_password(VALID_PASSWORD),
        is_active=False,
        email_verified_at=datetime.now(timezone.utc),
    )
    deleted = User(
        email="deleted@example.com",
        password_hash=hash_password(VALID_PASSWORD),
        is_active=True,
        deleted_at=datetime.now(timezone.utc),
        email_verified_at=datetime.now(timezone.utc),
    )
    db_session.add_all([inactive, deleted])
    db_session.flush()

    for email in ("inactive@example.com", "deleted@example.com"):
        resp = api_client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": VALID_PASSWORD},
        )
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "invalid_credentials"


def test_refresh_rotation_reuse_detection_and_csrf_protection(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    _register_and_verify(api_client, email_outbox, email="refresh@example.com")
    login_resp = api_client.post(
        "/api/v1/auth/login",
        json={"email": "refresh@example.com", "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200
    old_refresh = login_resp.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert old_refresh is not None

    # Missing CSRF custom header rejected
    no_csrf = api_client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "http://localhost:3000"},
    )
    assert no_csrf.status_code == 403

    # Disallowed Origin rejected
    bad_origin = api_client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": "https://evil.example.com",
            settings.CSRF_HEADER_NAME: settings.CSRF_HEADER_VALUE,
        },
    )
    assert bad_origin.status_code == 403

    # Valid refresh rotates token and issues new access token
    refresh_resp = api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS)
    assert refresh_resp.status_code == 200
    new_access = refresh_resp.json()["access_token"]
    new_refresh = refresh_resp.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert new_refresh is not None
    assert new_refresh != old_refresh

    # New access token works on authenticated endpoint (logout-all checked later; verify session state)
    sessions = db_session.execute(
        select(UserSession).order_by(UserSession.created_at.asc())
    ).scalars().all()
    assert len(sessions) == 2
    assert sessions[0].revoked_at is not None
    assert sessions[1].revoked_at is None

    # Reuse of already-rotated old refresh token triggers revocation of ALL active sessions
    api_client.cookies.clear()
    api_client.cookies.set(
        settings.REFRESH_COOKIE_NAME,
        old_refresh,
        path=settings.REFRESH_COOKIE_PATH,
    )
    reuse_resp = api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS)
    assert reuse_resp.status_code == 401
    assert reuse_resp.json()["error"]["code"] == "refresh_token_reused"
    assert "max-age=0" in reuse_resp.headers.get("set-cookie", "").lower()

    db_session.expire_all()
    all_sessions = db_session.execute(select(UserSession)).scalars().all()
    assert all(s.revoked_at is not None for s in all_sessions)

    # Access token from the previously active rotated session is now rejected
    logout_all_attempt = api_client.post(
        "/api/v1/auth/logout-all",
        headers={"Authorization": f"Bearer {new_access}"},
    )
    assert logout_all_attempt.status_code == 401


def test_expired_refresh_token_rejected_and_cookie_cleared(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    _register_and_verify(api_client, email_outbox, email="expiredrt@example.com")
    login_resp = api_client.post(
        "/api/v1/auth/login",
        json={"email": "expiredrt@example.com", "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200

    session = db_session.execute(select(UserSession)).scalar_one()
    session.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db_session.flush()

    resp = api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "refresh_token_expired"
    assert "max-age=0" in resp.headers.get("set-cookie", "").lower()


def test_logout_and_logout_all_isolation(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    _register_and_verify(api_client, email_outbox, email="user1@example.com")
    _register_and_verify(api_client, email_outbox, email="user2@example.com")

    # User 1 logs in twice; User 2 logs in once
    u1_login_1 = api_client.post(
        "/api/v1/auth/login",
        json={"email": "user1@example.com", "password": VALID_PASSWORD},
    )
    u1_token_1 = u1_login_1.json()["access_token"]
    u1_login_2 = api_client.post(
        "/api/v1/auth/login",
        json={"email": "user1@example.com", "password": VALID_PASSWORD},
    )
    u1_token_2 = u1_login_2.json()["access_token"]
    u1_cookie_2 = u1_login_2.cookies.get(settings.REFRESH_COOKIE_NAME)

    u2_login = api_client.post(
        "/api/v1/auth/login",
        json={"email": "user2@example.com", "password": VALID_PASSWORD},
    )
    u2_token = u2_login.json()["access_token"]
    u2_cookie = u2_login.cookies.get(settings.REFRESH_COOKIE_NAME)

    # Logout User 1's second session using its refresh cookie
    assert u1_cookie_2 is not None
    api_client.cookies.clear()
    api_client.cookies.set(
        settings.REFRESH_COOKIE_NAME,
        u1_cookie_2,
        path=settings.REFRESH_COOKIE_PATH,
    )
    logout_resp = api_client.post("/api/v1/auth/logout", headers=CSRF_HEADERS)
    assert logout_resp.status_code == 200
    assert "max-age=0" in logout_resp.headers.get("set-cookie", "").lower()

    # User 1 session 2's access token is revoked, session 1 still active
    assert (
        api_client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {u1_token_2}"},
        ).status_code
        == 401
    )

    # User 1 calls logout-all with session 1's access token
    logout_all_resp = api_client.post(
        "/api/v1/auth/logout-all",
        headers={"Authorization": f"Bearer {u1_token_1}"},
    )
    assert logout_all_resp.status_code == 200

    # User 1 session 1 is now revoked, while User 2's session remains untouched
    assert (
        api_client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {u1_token_1}"},
        ).status_code
        == 401
    )

    assert u2_cookie is not None
    api_client.cookies.clear()
    api_client.cookies.set(
        settings.REFRESH_COOKIE_NAME,
        u2_cookie,
        path=settings.REFRESH_COOKIE_PATH,
    )
    u2_refresh = api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS)
    assert u2_refresh.status_code == 200
    assert u2_token != u2_refresh.json()["access_token"]


def test_concurrent_refresh_attempts_only_one_succeeds() -> None:
    """Verify PostgreSQL row locking prevents two concurrent refresh calls from both succeeding."""
    unique_email = f"concurrent-{uuid.uuid4()}@example.com"
    user_id = None

    with SessionLocal() as setup_db:
        user = User(
            email=unique_email,
            password_hash=hash_password(VALID_PASSWORD),
            is_active=True,
            email_verified_at=datetime.now(timezone.utc),
        )
        setup_db.add(user)
        setup_db.commit()
        setup_db.refresh(user)
        user_id = user.id

    try:
        with TestClient(app) as client:
            login_resp = client.post(
                "/api/v1/auth/login",
                json={"email": unique_email, "password": VALID_PASSWORD},
            )
            assert login_resp.status_code == 200
            raw_refresh = login_resp.cookies.get(settings.REFRESH_COOKIE_NAME)
            assert raw_refresh is not None

        def _do_refresh() -> int:
            with TestClient(app) as thread_client:
                thread_client.cookies.set(
                    settings.REFRESH_COOKIE_NAME,
                    raw_refresh,
                    path=settings.REFRESH_COOKIE_PATH,
                )
                r = thread_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS)
                return r.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_do_refresh)
            f2 = pool.submit(_do_refresh)
            statuses = sorted([f1.result(), f2.result()])

        assert statuses == [200, 401]
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                target = cleanup_db.get(User, user_id)
                if target is not None:
                    cleanup_db.delete(target)
                    cleanup_db.commit()


def test_forgot_and_reset_password_flow_revokes_sessions(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    _register_and_verify(api_client, email_outbox, email="resetter@example.com")
    login_resp = api_client.post(
        "/api/v1/auth/login",
        json={"email": "resetter@example.com", "password": VALID_PASSWORD},
    )
    assert login_resp.status_code == 200
    old_access_token = login_resp.json()["access_token"]
    old_refresh = login_resp.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert old_refresh is not None

    # Generic response for nonexistent email
    missing_resp = api_client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "nonexistent@example.com"},
    )
    assert missing_resp.status_code == 200

    # Existing verified account receives reset email
    existing_resp = api_client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "resetter@example.com"},
    )
    assert existing_resp.status_code == 200
    assert existing_resp.json() == missing_resp.json()

    reset_token = email_outbox.sent_messages[-1].debug_token
    assert reset_token is not None

    # Weak new password rejected
    weak_resp = api_client.post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token, "new_password": "short"},
    )
    assert weak_resp.status_code == 422

    # Valid password reset succeeds
    new_password = "another super secure passphrase 2026"
    ok_resp = api_client.post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token, "new_password": new_password},
    )
    assert ok_resp.status_code == 200

    # Reusing the same reset token fails
    reuse_resp = api_client.post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token, "new_password": "third secure passphrase 2026"},
    )
    assert reuse_resp.status_code == 400
    assert reuse_resp.json()["error"]["code"] == "invalid_reset_token"

    # Existing access token and refresh token are both revoked after reset
    assert (
        api_client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {old_access_token}"},
        ).status_code
        == 401
    )
    api_client.cookies.clear()
    api_client.cookies.set(
        settings.REFRESH_COOKIE_NAME,
        old_refresh,
        path=settings.REFRESH_COOKIE_PATH,
    )
    assert api_client.post("/api/v1/auth/refresh", headers=CSRF_HEADERS).status_code == 401

    # Old password fails, new password logs in
    assert (
        api_client.post(
            "/api/v1/auth/login",
            json={"email": "resetter@example.com", "password": VALID_PASSWORD},
        ).status_code
        == 401
    )
    new_login = api_client.post(
        "/api/v1/auth/login",
        json={"email": "resetter@example.com", "password": new_password},
    )
    assert new_login.status_code == 200


def test_reset_password_rejects_invalid_and_expired_tokens(
    api_client: TestClient,
    db_session: Session,
    email_outbox: InMemoryEmailService,
) -> None:
    user_data = _register_and_verify(
        api_client,
        email_outbox,
        email="expiredreset@example.com",
    )
    user_id = uuid.UUID(user_data["id"])

    expired_raw = "expired-reset-token"
    db_session.add(
        AccountToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(expired_raw),
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        )
    )
    db_session.flush()

    assert (
        api_client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": "nonexistent-reset-token",
                "new_password": "new strong passphrase 2026",
            },
        ).status_code
        == 400
    )

    assert (
        api_client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": expired_raw,
                "new_password": "new strong passphrase 2026",
            },
        ).status_code
        == 400
    )
