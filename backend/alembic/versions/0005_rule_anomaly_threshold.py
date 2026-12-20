"""Add anomaly_threshold column to detection_rules

Revision ID: 0005_rule_anomaly_threshold
Revises: 0004_rbac_audit_2fa
Create Date: 2026-01-05 00:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_rule_anomaly_threshold"
down_revision: Union[str, None] = "0004_rbac_audit_2fa"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "detection_rules",
        sa.Column("anomaly_threshold", sa.Integer(), nullable=False, server_default="5"),
    )


def downgrade() -> None:
    op.drop_column("detection_rules", "anomaly_threshold")
