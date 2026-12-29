import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class QueryExecution(Base):
    __tablename__ = "query_executions"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    connection_id: Mapped[uuid.UUID] = mapped_column(
        nullable=False,
    )

    conversation_id: Mapped[uuid.UUID | None] = mapped_column(
        nullable=True,
    )

    message_id: Mapped[uuid.UUID | None] = mapped_column(
        nullable=True,
    )

    sql_text: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )

    row_count: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    execution_time_ms: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    result_metadata: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )

    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    error_code: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["connection_id", "user_id"],
            ["database_connections.id", "database_connections.user_id"],
            ondelete="CASCADE",
            name="fk_query_executions_connection_user",
        ),
        ForeignKeyConstraint(
            ["conversation_id", "user_id"],
            ["conversations.id", "conversations.user_id"],
            name="fk_query_executions_conversation_user",
        ),
        ForeignKeyConstraint(
            ["message_id", "user_id"],
            ["messages.id", "messages.user_id"],
            name="fk_query_executions_message_user",
        ),
        CheckConstraint(
            "status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'timed_out')",
            name="valid_status",
        ),
        CheckConstraint(
            "row_count IS NULL OR row_count >= 0",
            name="non_negative_row_count",
        ),
        CheckConstraint(
            "execution_time_ms IS NULL OR execution_time_ms >= 0",
            name="non_negative_execution_time_ms",
        ),
        Index("ix_query_executions_user_created", "user_id", "created_at"),
        Index("ix_query_executions_connection_created", "connection_id", "created_at"),
        Index(
            "ix_query_executions_conversation_created",
            "conversation_id",
            "created_at",
        ),
        Index("ix_query_executions_user_status", "user_id", "status"),
    )
