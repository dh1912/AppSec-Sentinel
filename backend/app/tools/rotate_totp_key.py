"""CLI xoay khóa mã hóa TOTP (Fernet) cho bảng user_accounts."""

import argparse
import asyncio
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.db import AsyncSessionLocal, UserAccountModel
from app.core.security import decrypt_totp_secret_with_rotation, encrypt_totp_secret


async def rotate_all_totp_secrets(
    db: AsyncSession,
    primary_key: str,
    previous_keys: Iterable[str] = (),
    *,
    dry_run: bool = False,
) -> dict[str, int]:
    """Giải mã toàn bộ totp_secret/pending_totp_secret và mã hóa lại bằng primary_key khi đang dùng khóa cũ."""
    rows = (await db.execute(select(UserAccountModel))).scalars().all()
    rotated = 0
    already_current = 0
    failed = 0
    now = datetime.now(timezone.utc)
    prev_list = [k.strip() for k in previous_keys if isinstance(k, str) and k.strip()]

    for row in rows:
        row_updated = False
        row_checked = False
        for field in ("totp_secret", "pending_totp_secret"):
            cipher = getattr(row, field, None)
            if not cipher:
                continue
            row_checked = True
            try:
                plaintext, needs_reencrypt = decrypt_totp_secret_with_rotation(
                    cipher,
                    primary_key,
                    prev_list,
                )
            except ValueError:
                failed += 1
                continue
            if needs_reencrypt:
                if not dry_run:
                    setattr(row, field, encrypt_totp_secret(plaintext, primary_key))
                row_updated = True
        if row_updated:
            rotated += 1
            if not dry_run:
                row.updated_at = now
        elif row_checked:
            already_current += 1

    if rotated > 0 and not dry_run:
        await db.commit()

    return {
        "total_users": len(rows),
        "rotated": rotated,
        "already_current": already_current,
        "failed": failed,
    }


async def _run_cli(dry_run: bool) -> int:
    async with AsyncSessionLocal() as db:
        summary = await rotate_all_totp_secrets(
            db,
            settings.totp_encryption_key,
            settings.totp_encryption_keys_previous,
            dry_run=dry_run,
        )
    print(
        f"[TOTP-ROTATE] dry_run={dry_run} total_users={summary['total_users']} "
        f"rotated={summary['rotated']} already_current={summary['already_current']} failed={summary['failed']}"
    )
    return 1 if summary["failed"] > 0 else 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Xoay khóa mã hóa TOTP bằng TOTP_ENCRYPTION_KEY và TOTP_ENCRYPTION_KEYS_PREVIOUS.")
    parser.add_argument("--dry-run", action="store_true", help="Chỉ kiểm tra số lượng bản ghi cần xoay khóa, không ghi DB.")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run_cli(dry_run=args.dry_run)))


if __name__ == "__main__":
    main()
