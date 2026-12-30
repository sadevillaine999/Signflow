from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "003"
down_revision = "002"


def upgrade() -> None:
    op.create_table(
        "installations",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "build_id", sa.Integer, sa.ForeignKey("ipa_files.id"), nullable=False
        ),
        sa.Column("device", sa.String, nullable=False),
        sa.Column("team", sa.String),
        sa.Column("expires", sa.String),
        sa.Column(
            "created_at", sa.DateTime, server_default=sa.func.now(), nullable=False
        ),
    )
