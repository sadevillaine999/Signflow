from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "002"
down_revision = "001"


def upgrade() -> None:
    op.create_table(
        "signing_assets",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("kind", sa.String, nullable=False),
        sa.Column("label", sa.String, nullable=False),
        sa.Column("expires", sa.String, nullable=False),
        sa.Column("fingerprint", sa.String, unique=True, nullable=False),
        sa.Column("payload", sa.LargeBinary, nullable=False),
    )
    op.create_table(
        "signed_builds",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "build_id", sa.Integer, sa.ForeignKey("ipa_files.id"), nullable=False
        ),
        *(
            sa.Column(n, sa.String, nullable=False)
            for n in ("certificate", "profile", "file_name", "sha256")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
