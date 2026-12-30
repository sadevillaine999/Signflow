from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "001"
down_revision = None


def upgrade() -> None:
    if not sa.inspect(op.get_bind()).has_table("ipa_files"):
        op.create_table(
            "ipa_files",
            sa.Column("id", sa.Integer, primary_key=True),
            *(
                sa.Column(field, sa.String, nullable=False)
                for field in ("name", "bundle_id", "version", "build", "file_name")
            ),
            sa.Column("size", sa.Integer, nullable=False),
            sa.Column("sha256", sa.String(64), unique=True, nullable=False),
        )
    op.create_table(
        "users",
        sa.Column("username", sa.String, primary_key=True),
        sa.Column("salt", sa.String, nullable=False),
        sa.Column("digest", sa.String, nullable=False),
        sa.Column("role", sa.String, nullable=False),
        sa.CheckConstraint("role IN ('admin','viewer')"),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("actor", sa.String, nullable=False),
        sa.Column("action", sa.String, nullable=False),
        sa.Column(
            "build_id", sa.Integer, sa.ForeignKey("ipa_files.id"), nullable=False
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
