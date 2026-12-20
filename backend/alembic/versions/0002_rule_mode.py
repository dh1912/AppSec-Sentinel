"""Add mode column to detection_rules

Revision ID: 0002_rule_mode
Revises: 0001_initial_schema
Create Date: 2026-01-02 00:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_rule_mode"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "detection_rules",
        sa.Column("mode", sa.String(length=24), nullable=False, server_default="enforce"),
    )


def downgrade() -> None:
    op.drop_column("detection_rules", "mode")
