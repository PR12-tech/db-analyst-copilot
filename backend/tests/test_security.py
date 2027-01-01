from datetime import timedelta
import uuid

import jwt
import pytest

from app.core.config import settings
from app.core.security import (
    TokenError,
    constant_time_compare,
    create_access_token,
    decode_access_token,
    generate_opaque_token,
    hash_password,
    hash_token,
    validate_password_policy,
    verify_password,
)


def test_password_policy_accepts_valid_passphrase_and_rejects_weak() -> None:
    # No arbitrary symbol/uppercase rules required as long as length >= 12
    validate_password_policy("correct horse battery staple")

    with pytest.raises(ValueError):
        validate_password_policy("short123")

    with pytest.raises(ValueError):
        validate_password_policy("            ")

    with pytest.raises(ValueError):
        validate_password_policy("a" * (settings.PASSWORD_MAX_LENGTH + 1))


def test_password_hashing_and_verification() -> None:
    password = "my secure passphrase 2026"
    hashed_1 = hash_password(password)
    hashed_2 = hash_password(password)

    assert hashed_1.startswith("$argon2id$")
    assert hashed_1 != hashed_2
    assert hashed_1 != password
    assert verify_password(password, hashed_1) is True
    assert verify_password("wrong password value", hashed_1) is False
    assert verify_password("", hashed_1) is False
    assert verify_password(password, "not-a-valid-argon2-hash") is False


def test_jwt_creation_and_decoding() -> None:
    user_id = uuid.uuid4()
    session_id = uuid.uuid4()
    token = create_access_token(user_id=user_id, session_id=session_id)

    payload = decode_access_token(token)
    assert payload.user_id == user_id
    assert payload.session_id == session_id
    assert payload.jti
    assert payload.expires_at > payload.issued_at


def test_jwt_rejects_invalid_signature_expired_missing_claims_and_wrong_type() -> None:
    user_id = uuid.uuid4()
    session_id = uuid.uuid4()

    # Invalid signature
    bad_sig = jwt.encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "type": "access",
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
            "iat": 1700000000,
            "exp": 9999999999,
            "jti": str(uuid.uuid4()),
        },
        "wrong-secret-key-at-least-32-characters-long",
        algorithm=settings.JWT_ALGORITHM,
    )
    with pytest.raises(TokenError):
        decode_access_token(bad_sig)

    # Expired token
    expired = create_access_token(
        user_id=user_id,
        session_id=session_id,
        expires_delta=timedelta(seconds=-10),
    )
    with pytest.raises(TokenError):
        decode_access_token(expired)

    # Missing required claim (sid)
    missing_sid = jwt.encode(
        {
            "sub": str(user_id),
            "type": "access",
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
            "iat": 1700000000,
            "exp": 9999999999,
            "jti": str(uuid.uuid4()),
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    with pytest.raises(TokenError):
        decode_access_token(missing_sid)

    # Wrong token type
    wrong_type = jwt.encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "type": "refresh",
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
            "iat": 1700000000,
            "exp": 9999999999,
            "jti": str(uuid.uuid4()),
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    with pytest.raises(TokenError):
        decode_access_token(wrong_type)

    with pytest.raises(TokenError):
        decode_access_token("not.a.jwt")


def test_opaque_token_and_hashing() -> None:
    raw_1 = generate_opaque_token()
    raw_2 = generate_opaque_token()
    assert raw_1 != raw_2
    assert len(raw_1) >= 32

    digest = hash_token(raw_1)
    assert len(digest) == 64
    assert digest != raw_1
    assert constant_time_compare(digest, hash_token(raw_1)) is True
    assert constant_time_compare(digest, hash_token(raw_2)) is False
