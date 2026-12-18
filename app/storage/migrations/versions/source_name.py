"""Remember the chosen file's basename, never its original location."""

import sqlalchemy as sa
from alembic import op

revision = "004"
down_revision = "003"


def upgrade():
    op.add_column("ipa_files", sa.Column("source_name", sa.String, nullable=True))
