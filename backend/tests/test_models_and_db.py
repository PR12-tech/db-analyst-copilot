from collections.abc import Generator
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.db.base import Base
from app.db.session import engine, get_db
from app.models import (
    AccountToken,
    Conversation,
    DatabaseConnection,
    Message,
    QueryExecution,
    SavedQuery,
    SchemaSnapshot,
    User,
    UserSession,
)

EXPECTED_TABLES = {
    "users",
    "user_sessions",
    "account_tokens",
    "database_connections",
    "schema_snapshots",
    "conversations",
    "messages",
    "query_executions",
    "saved_queries",
}


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Run each DB test inside an isolated rolled-back transaction."""
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, autoflush=False, autocommit=False)
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


def _make_user(email: str) -> User:
    return User(
        email=email,
        password_hash="$2b$12$example_hashed_password_value",
        full_name="Test Analyst",
    )


def _make_connection(user_id: uuid.UUID, name: str = "Primary PG") -> DatabaseConnection:
    return DatabaseConnection(
        user_id=user_id,
        name=name,
        db_type="postgresql",
        host="localhost",
        port=5432,
        database_name="analytics",
        username="readonly_user",
        credential_ciphertext=b"encrypted-bytes",
        credential_key_version=1,
    )


def test_all_nine_models_registered_in_metadata() -> None:
    assert EXPECTED_TABLES.issubset(set(Base.metadata.tables.keys()))
    assert set(Base.metadata.tables.keys()) == EXPECTED_TABLES


def test_live_database_has_all_nine_tables_and_indexes() -> None:
    inspector = inspect(engine)
    db_tables = set(inspector.get_table_names())
    assert EXPECTED_TABLES.issubset(db_tables)

    user_indexes = {idx["name"] for idx in inspector.get_indexes("users")}
    assert {"uq_users_active_email", "ix_users_is_active"}.issubset(user_indexes)

    snapshot_fks = inspector.get_foreign_keys("schema_snapshots")
    assert any(
        fk["referred_table"] == "database_connections"
        and fk["constrained_columns"] == ["connection_id", "user_id"]
        for fk in snapshot_fks
    )

    message_fks = inspector.get_foreign_keys("messages")
    assert any(
        fk["referred_table"] == "conversations"
        and fk["constrained_columns"] == ["conversation_id", "user_id"]
        for fk in message_fks
    )


def test_get_db_dependency_yields_and_closes() -> None:
    gen = get_db()
    session = next(gen)
    assert session.execute(text("SELECT 1")).scalar() == 1
    with pytest.raises(StopIteration):
        next(gen)


def test_user_email_partial_uniqueness_and_soft_delete_reuse(
    db_session: Session,
) -> None:
    u1 = _make_user("Alice@Example.com")
    db_session.add(u1)
    db_session.flush()

    # Case-insensitive duplicate active email must fail
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(_make_user("alice@example.com"))
            db_session.flush()

    # Soft-deleting first user allows reusing the email
    u1.deleted_at = datetime.now(timezone.utc)
    db_session.flush()

    u2 = _make_user("alice@example.com")
    db_session.add(u2)
    db_session.flush()
    assert u2.id != u1.id


def test_account_token_purpose_check_constraint(db_session: Session) -> None:
    user = _make_user("token-user@example.com")
    db_session.add(user)
    db_session.flush()

    valid_token = AccountToken(
        user_id=user.id,
        purpose="email_verification",
        token_hash=f"hash-{uuid.uuid4()}",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(valid_token)
    db_session.flush()

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                AccountToken(
                    user_id=user.id,
                    purpose="invalid_purpose",
                    token_hash=f"hash-{uuid.uuid4()}",
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                )
            )
            db_session.flush()


def test_database_connection_constraints(db_session: Session) -> None:
    user = _make_user("conn-owner@example.com")
    db_session.add(user)
    db_session.flush()

    conn = _make_connection(user.id, name="Prod Warehouse")
    db_session.add(conn)
    db_session.flush()

    # Duplicate active name for same user must fail
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(_make_connection(user.id, name="Prod Warehouse"))
            db_session.flush()

    # Out-of-range port must fail
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            bad_port_conn = _make_connection(user.id, name="Bad Port")
            bad_port_conn.port = 70000
            db_session.add(bad_port_conn)
            db_session.flush()


def test_ownership_composite_foreign_keys_block_cross_user_access(
    db_session: Session,
) -> None:
    user_a = _make_user("user-a@example.com")
    user_b = _make_user("user-b@example.com")
    db_session.add_all([user_a, user_b])
    db_session.flush()

    conn_a = _make_connection(user_a.id, name="User A DB")
    db_session.add(conn_a)
    db_session.flush()

    conv_a = Conversation(
        user_id=user_a.id,
        connection_id=conn_a.id,
        title="Revenue Analysis",
    )
    db_session.add(conv_a)
    db_session.flush()

    # Cross-user SchemaSnapshot blocked
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                SchemaSnapshot(
                    user_id=user_b.id,
                    connection_id=conn_a.id,
                    schema_data={"tables": []},
                    schema_hash="abc123",
                )
            )
            db_session.flush()

    # Cross-user Conversation -> Connection blocked
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                Conversation(
                    user_id=user_b.id,
                    connection_id=conn_a.id,
                    title="Hijacked",
                )
            )
            db_session.flush()

    # Cross-user Message -> Conversation blocked
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                Message(
                    conversation_id=conv_a.id,
                    user_id=user_b.id,
                    role="user",
                    content="Unauthorized message",
                    sequence_number=1,
                )
            )
            db_session.flush()

    # Cross-user QueryExecution -> Connection blocked
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                QueryExecution(
                    user_id=user_b.id,
                    connection_id=conn_a.id,
                    sql_text="SELECT 1",
                )
            )
            db_session.flush()

    # Cross-user SavedQuery -> Connection blocked
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(
                SavedQuery(
                    user_id=user_b.id,
                    connection_id=conn_a.id,
                    name="Stolen Query",
                    sql_text="SELECT 1",
                )
            )
            db_session.flush()


def test_full_domain_graph_and_user_cascade_delete(db_session: Session) -> None:
    user = _make_user("lifecycle@example.com")
    db_session.add(user)
    db_session.flush()

    session_row = UserSession(
        user_id=user.id,
        refresh_token_hash=f"rt-{uuid.uuid4()}",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    conn = _make_connection(user.id, name="App Analytics")
    db_session.add_all([session_row, conn])
    db_session.flush()

    snapshot = SchemaSnapshot(
        user_id=user.id,
        connection_id=conn.id,
        schema_data={"tables": ["orders"]},
        schema_hash="sha256-test",
        metadata_={"source": "test"},
    )
    conv = Conversation(
        user_id=user.id,
        connection_id=conn.id,
        title="Orders exploration",
    )
    db_session.add_all([snapshot, conv])
    db_session.flush()

    msg = Message(
        conversation_id=conv.id,
        user_id=user.id,
        role="user",
        content="Show total orders",
        sequence_number=1,
    )
    db_session.add(msg)
    db_session.flush()

    execution = QueryExecution(
        user_id=user.id,
        connection_id=conn.id,
        conversation_id=conv.id,
        message_id=msg.id,
        sql_text="SELECT COUNT(*) FROM orders",
        status="succeeded",
        row_count=1,
        execution_time_ms=12,
        result_metadata={"columns": ["count"]},
    )
    saved = SavedQuery(
        user_id=user.id,
        connection_id=conn.id,
        name="Total Orders",
        sql_text="SELECT COUNT(*) FROM orders",
    )
    db_session.add_all([execution, saved])
    db_session.flush()

    # Deleting owning user must cascade cleanly across all dependent tables
    db_session.delete(user)
    db_session.flush()
