"""Add last_seen_at column to vuln_findings

Revision ID: 0003_vuln_last_seen
Revises: 0002_rule_mode
Create Date: 2026-01-03 00:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_vuln_last_seen"
down_revision: Union[str, None] = "0002_rule_mode"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "vuln_findings",
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )


def downgrade() -> None:
    op.drop_column("vuln_findings", "last_seen_at")
