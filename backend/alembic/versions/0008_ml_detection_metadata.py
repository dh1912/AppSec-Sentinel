"""Add attack_events.detection_source and attack_events.ml_score columns.

Revision ID: 0008_ml_detection_metadata
Revises: 0007_token_version_and_rule_controls
Create Date: 2026-12-20
"""

from alembic import op
import sqlalchemy as sa

revision = "0008_ml_detection_metadata"
down_revision = "0007_token_version_and_rule_controls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "attack_events",
        sa.Column("detection_source", sa.String(length=16), nullable=False, server_default="rule"),
    )
    op.add_column(
        "attack_events",
        sa.Column("ml_score", sa.Float(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("attack_events", "ml_score")
    op.drop_column("attack_events", "detection_source")
