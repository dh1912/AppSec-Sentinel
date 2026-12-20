"""CLI khởi tạo/đặt lại TOTP 2FA ngoài băng tần cho tài khoản SOC."""

from __future__ import annotations

import argparse
import asyncio
import secrets
from datetime import datetime, timezone
from typing import TypedDict

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.db import AsyncSessionLocal, UserAccountModel
from app.core.security import (
    build_totp_uri,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
)


class Bootstrap2FAResult(TypedDict):
    username: str
    secret: str
    otpauth_uri: str
    recovery_codes: list[str]


async def bootstrap_user_2fa(
    db: AsyncSession,
    username: str,
    *,
    role: str = "admin",
) -> Bootstrap2FAResult:
    """Sinh bí mật TOTP mới và 8 mã khôi phục cho tài khoản; mã hóa Fernet trước khi lưu DB."""
    clean_user = (username or "").strip()
    if not clean_user:
        raise ValueError("Tên người dùng không được để trống.")
    if not settings.totp_encryption_key.strip():
        raise ValueError("TOTP_ENCRYPTION_KEY chưa được cấu hình.")

    secret = generate_totp_secret()
    encrypted_secret = encrypt_totp_secret(secret, settings.totp_encryption_key)
    recovery_codes, recovery_hashes_json = generate_recovery_codes(8)
    now = datetime.now(timezone.utc)

    row = await db.get(UserAccountModel, clean_user)
    if row is None:
        if clean_user not in ("admin", "soc-admin"):
            raise ValueError(f"Không tìm thấy người dùng '{clean_user}'.")
        salt_b64, hash_b64 = hash_password(settings.soc_admin_password.strip() or secrets.token_urlsafe(24))
        row = UserAccountModel(
            username=clean_user,
            role=role,
            salt_b64=salt_b64,
            password_hash_b64=hash_b64,
            totp_secret=encrypted_secret,
            pending_totp_secret=None,
            totp_enabled=True,
            last_used_totp_step=0,
            recovery_codes_json=recovery_hashes_json,
            token_version=1,
            updated_at=now,
        )
        db.add(row)
    else:
        row.totp_secret = encrypted_secret
        row.pending_totp_secret = None
        row.totp_enabled = True
        row.last_used_totp_step = 0
        row.recovery_codes_json = recovery_hashes_json
        row.token_version = int(getattr(row, "token_version", 1) or 1) + 1
        row.updated_at = now

    await db.commit()
    return {
        "username": clean_user,
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, clean_user),
        "recovery_codes": recovery_codes,
    }


async def _run_cli(username: str) -> int:
    async with AsyncSessionLocal() as db:
        result = await bootstrap_user_2fa(db, username)
    print(f"[2FA-BOOTSTRAP] user={result['username']}")
    print(f"TOTP_SECRET={result['secret']}")
    print(f"OTPAUTH_URI={result['otpauth_uri']}")
    print("RECOVERY_CODES (lưu ngay, chỉ hiển thị một lần):")
    for code in result["recovery_codes"]:
        print(f"  - {code}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Khởi tạo TOTP 2FA ngoài băng tần cho tài khoản SOC.")
    parser.add_argument("--user", required=True, help="Tên tài khoản (ví dụ: admin)")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run_cli(args.user)))


if __name__ == "__main__":
    main()
