"""Initial AppSec Sentinel schema and composite indexes

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-01-01 00:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "attack_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_code", sa.String(length=24), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("origin", sa.String(length=64), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("endpoint", sa.Text(), nullable=False),
        sa.Column("attack_type", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("rule_name", sa.String(length=255), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("matched_pattern", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("auto_blocked", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attack_events_event_code", "attack_events", ["event_code"], unique=True)
    op.create_index("ix_attack_events_occurred_at", "attack_events", ["occurred_at"], unique=False)
    op.create_index("ix_attack_events_source_ip", "attack_events", ["source_ip"], unique=False)
    op.create_index("ix_attack_events_attack_type", "attack_events", ["attack_type"], unique=False)
    op.create_index(
        "ix_attack_events_type_occurred",
        "attack_events",
        ["attack_type", "occurred_at"],
        unique=False,
    )

    op.create_table(
        "blocked_ips",
        sa.Column("ip", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("trigger_type", sa.String(length=16), nullable=False),
        sa.Column("attack_type", sa.String(length=32), nullable=False),
        sa.Column("layer", sa.String(length=32), nullable=False),
        sa.Column("enforcement_status", sa.String(length=64), nullable=False),
        sa.Column("blocked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("hit_count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("ip"),
    )
    op.create_index("ix_blocked_ips_expires_at", "blocked_ips", ["expires_at"], unique=False)

    op.create_table(
        "whitelist_ips",
        sa.Column("ip", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=255), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("ip"),
    )

    op.create_table(
        "fim_baselines",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("file_path", sa.Text(), nullable=False),
        sa.Column("service_name", sa.String(length=64), nullable=False),
        sa.Column("baseline_sha256", sa.String(length=64), nullable=False),
        sa.Column("current_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("changed_by", sa.String(length=128), nullable=True),
        sa.Column("last_checked", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("file_path"),
    )

    op.create_table(
        "vuln_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_key", sa.String(length=255), nullable=False),
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("component", sa.String(length=128), nullable=False),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vuln_findings_finding_key", "vuln_findings", ["finding_key"], unique=True)
    op.create_index("ix_vuln_findings_cve_id", "vuln_findings", ["cve_id"], unique=False)

    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("attack_type", sa.String(length=32), nullable=False),
        sa.Column("mechanism", sa.String(length=128), nullable=False),
        sa.Column("threshold_value", sa.Integer(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("auto_block", sa.Boolean(), nullable=False),
        sa.Column("block_ttl_minutes", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "admin_credentials",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("salt_b64", sa.String(length=64), nullable=False),
        sa.Column("password_hash_b64", sa.String(length=128), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "system_flags",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )


def downgrade() -> None:
    op.drop_table("system_flags")
    op.drop_table("admin_credentials")
    op.drop_table("detection_rules")
    op.drop_index("ix_vuln_findings_cve_id", table_name="vuln_findings")
    op.drop_index("ix_vuln_findings_finding_key", table_name="vuln_findings")
    op.drop_table("vuln_findings")
    op.drop_table("fim_baselines")
    op.drop_table("whitelist_ips")
    op.drop_index("ix_blocked_ips_expires_at", table_name="blocked_ips")
    op.drop_table("blocked_ips")
    op.drop_index("ix_attack_events_type_occurred", table_name="attack_events")
    op.drop_index("ix_attack_events_attack_type", table_name="attack_events")
    op.drop_index("ix_attack_events_source_ip", table_name="attack_events")
    op.drop_index("ix_attack_events_occurred_at", table_name="attack_events")
    op.drop_index("ix_attack_events_event_code", table_name="attack_events")
    op.drop_table("attack_events")
