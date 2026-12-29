import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SchemaSnapshot(Base):
    __tablename__ = "schema_snapshots"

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

    schema_data: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False,
    )

    schema_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    metadata_: Mapped[dict] = mapped_column(
        "metadata",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["connection_id", "user_id"],
            ["database_connections.id", "database_connections.user_id"],
            ondelete="CASCADE",
            name="fk_schema_snapshots_connection_user",
        ),
        Index("ix_schema_snapshots_user_connection", "user_id", "connection_id"),
        Index(
            "ix_schema_snapshots_connection_captured",
            "connection_id",
            "captured_at",
        ),
        Index("ix_schema_snapshots_schema_hash", "schema_hash"),
    )
