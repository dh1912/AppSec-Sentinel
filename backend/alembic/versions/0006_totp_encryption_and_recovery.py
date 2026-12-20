"""Encrypt TOTP secrets at rest and add pending secret, replay step, and recovery codes

Revision ID: 0006_totp_encryption_and_recovery
Revises: 0005_rule_anomaly_threshold
Create Date: 2026-01-06 00:00:00
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0006_totp_encryption_and_recovery"
down_revision: Union[str, None] = "0005_rule_anomaly_threshold"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("user_accounts") as batch_op:
        batch_op.alter_column(
            "totp_secret",
            existing_type=sa.String(length=128),
            type_=sa.String(length=256),
            existing_nullable=True,
        )
        batch_op.add_column(sa.Column("pending_totp_secret", sa.String(length=256), nullable=True))
        batch_op.add_column(
            sa.Column("last_used_totp_step", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("recovery_codes_json", sa.Text(), nullable=False, server_default="[]")
        )

    totp_key = (os.environ.get("TOTP_ENCRYPTION_KEY") or "").strip()
    if totp_key:
        from cryptography.fernet import Fernet

        fernet = Fernet(totp_key.encode("ascii"))
        bind = op.get_bind()
        rows = bind.execute(sa.text("SELECT username, totp_secret FROM user_accounts WHERE totp_secret IS NOT NULL")).fetchall()
        for username, secret_val in rows:
            if isinstance(secret_val, str) and secret_val and not secret_val.startswith("gAAAAA"):
                encrypted = fernet.encrypt(secret_val.encode("utf-8")).decode("utf-8")
                bind.execute(
                    sa.text("UPDATE user_accounts SET totp_secret = :enc WHERE username = :u"),
                    {"enc": encrypted, "u": username},
                )


def downgrade() -> None:
    with op.batch_alter_table("user_accounts") as batch_op:
        batch_op.drop_column("recovery_codes_json")
        batch_op.drop_column("last_used_totp_step")
        batch_op.drop_column("pending_totp_secret")
        batch_op.alter_column(
            "totp_secret",
            existing_type=sa.String(length=256),
            type_=sa.String(length=128),
            existing_nullable=True,
        )
