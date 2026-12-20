"""Add user_accounts.token_version, detection_rules.block_request, and seed NoSQLi/SSTI/Malformed-Input rules.

Revision ID: 0007_token_version_and_rule_controls
Revises: 0006_totp_encryption_and_recovery
Create Date: 2026-12-19
"""

from alembic import op
import sqlalchemy as sa

revision = "0007_token_version_and_rule_controls"
down_revision = "0006_totp_encryption_and_recovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_accounts",
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "detection_rules",
        sa.Column("block_request", sa.Boolean(), nullable=False, server_default=sa.true()),
    )

    rules_table = sa.table(
        "detection_rules",
        sa.column("id", sa.String),
        sa.column("name", sa.String),
        sa.column("attack_type", sa.String),
        sa.column("mechanism", sa.String),
        sa.column("threshold_value", sa.Integer),
        sa.column("window_seconds", sa.Integer),
        sa.column("severity", sa.String),
        sa.column("enabled", sa.Boolean),
        sa.column("auto_block", sa.Boolean),
        sa.column("block_request", sa.Boolean),
        sa.column("block_ttl_minutes", sa.Integer),
        sa.column("mode", sa.String),
        sa.column("anomaly_threshold", sa.Integer),
    )
    conn = op.get_bind()
    for row in (
        {
            "id": "RULE-NOSQLI-01",
            "name": "Phát hiện toán tử NoSQL Injection ($ne/$gt/$where/$regex)",
            "attack_type": "NoSQLi",
            "mechanism": "JSON Operator Key Inspector",
            "threshold_value": 1,
            "window_seconds": 1,
            "severity": "High",
            "enabled": True,
            "auto_block": False,
            "block_request": False,
            "block_ttl_minutes": 30,
            "mode": "detect_only",
            "anomaly_threshold": 5,
        },
        {
            "id": "RULE-SSTI-01",
            "name": "Phát hiện Server-Side Template Injection (SSTI)",
            "attack_type": "SSTI",
            "mechanism": "Template Expression Signature Matcher",
            "threshold_value": 1,
            "window_seconds": 1,
            "severity": "High",
            "enabled": True,
            "auto_block": False,
            "block_request": False,
            "block_ttl_minutes": 30,
            "mode": "detect_only",
            "anomaly_threshold": 5,
        },
        {
            "id": "RULE-MALFORMED-01",
            "name": "Chặn dữ liệu JSON lồng sâu bất thường (Malformed-Input)",
            "attack_type": "Malformed-Input",
            "mechanism": "JSON Depth Guard",
            "threshold_value": 1,
            "window_seconds": 1,
            "severity": "High",
            "enabled": True,
            "auto_block": False,
            "block_request": True,
            "block_ttl_minutes": 15,
            "mode": "enforce",
            "anomaly_threshold": 5,
        },
    ):
        existing = conn.execute(
            sa.select(rules_table.c.id).where(rules_table.c.id == row["id"])
        ).first()
        if existing is None:
            conn.execute(rules_table.insert().values(**row))


def downgrade() -> None:
    op.execute(
        sa.text(
            "DELETE FROM detection_rules WHERE id IN ('RULE-NOSQLI-01', 'RULE-SSTI-01', 'RULE-MALFORMED-01')"
        )
    )
    op.drop_column("detection_rules", "block_request")
    op.drop_column("user_accounts", "token_version")
