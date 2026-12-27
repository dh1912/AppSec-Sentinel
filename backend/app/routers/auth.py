import logging
import hashlib
import hmac
import re
import secrets
import time
from datetime import (
    datetime,
    timezone,
)
from fastapi import (
    APIRouter,
    Body,
    Depends,
    Header,
    HTTPException,
    Request,
)
from fastapi.responses import JSONResponse
import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import INSECURE_PLACEHOLDERS, settings
from app.core.db import (
    AdminCredentialModel,
    UserAccountModel,
    get_db,
)
from app.core.security import (
    build_totp_uri,
    create_bearer_token,
    decrypt_totp_secret_with_rotation,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
    verify_and_consume_recovery_code,
    verify_bearer_token,
    verify_password,
    verify_totp_code_with_step,
)
from app import runtime
from app.deps import (
    AuthCredentialsRequest,
    MAX_FALLBACK_TICKETS,
    SelfPasswordChangeRequest,
    TotpSetupRequest,
    TotpVerifyRequest,
    UNIFORM_AUTH_ERROR,
    _DUMMY_HASH_B64,
    _DUMMY_SALT_B64,
    UserCreateRequest,
    UserPasswordResetRequest,
    UserRolePatchRequest,
    _audit_details,
    _check_2fa_lockout,
    _check_account_lockout,
    _clear_2fa_failures,
    _clear_known_good_login_ips,
    _clear_login_failures,
    _enforce_2fa_rate_limit,
    _enforce_auth_rate_limit,
    _enforce_auth_username_rate_limit,
    _extract_bearer_token,
    _get_trusted_ip,
    _mark_known_good_login_ip,
    _prune_expiring_dict,
    _record_2fa_failure,
    _record_login_failure,
    _record_username_login_failure,
    _reject_if_ip_blocked,
    _revoke_token_jti,
    _safe_client_ip,
    _write_audit_log,
    _write_throttled_login_failure_audit,
    require_admin_auth,
    require_enrollment_or_viewer_auth,
    require_enrollment_setup_or_viewer_auth,
    require_enrollment_verify_or_viewer_auth,
    require_viewer_auth,
    ws_tickets_fallback,
)
_INTERNAL_SERVICE_IDENTITIES = frozenset({"express-ws-bridge", "service", "system"})
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.get("/api/v1/auth/status")
async def auth_status(db: AsyncSession = Depends(get_db)):
    env_configured = bool(settings.soc_admin_password.strip())
    cred = await db.get(AdminCredentialModel, "primary")
    setup_required = (
        settings.app_env.strip().lower() != "production"
        and not env_configured
        and cred is None
    )
    return {
        "setup_required": setup_required,
    }


@router.post("/api/v1/auth/setup")
async def auth_setup(
    body: AuthCredentialsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    client_ip = _get_trusted_ip(request)
    await _reject_if_ip_blocked(client_ip)
    await _enforce_auth_rate_limit(client_ip)
    if settings.app_env.strip().lower() == "production" or settings.soc_admin_password.strip():
        raise HTTPException(status_code=403, detail="Mật khẩu quản trị đã được cấu hình từ hệ thống.")
    existing = await db.get(AdminCredentialModel, "primary")
    if existing:
        raise HTTPException(status_code=409, detail="Tài khoản quản trị ban đầu đã được thiết lập.")

    salt_b64, hash_b64 = hash_password(body.password.strip())
    db.add(AdminCredentialModel(id="primary", salt_b64=salt_b64, password_hash_b64=hash_b64))
    existing_admin_user = await db.get(UserAccountModel, "admin")
    if not existing_admin_user:
        db.add(
            UserAccountModel(
                username="admin",
                role="admin",
                salt_b64=salt_b64,
                password_hash_b64=hash_b64,
            )
        )
    await _write_audit_log(
        db,
        actor="admin",
        actor_role="admin",
        action="auth_setup",
        target="admin",
        ip_address=client_ip,
    )
    token = create_bearer_token("admin", settings.soc_token_secret, role="admin", token_version=1)
    return {"ok": True, "token": token, "role": "admin", "token_version": 1}


@router.post("/api/v1/auth/login")
async def auth_login(
    body: AuthCredentialsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    client_ip = _get_trusted_ip(request)
    username = (body.username or "admin").strip()
    await _reject_if_ip_blocked(client_ip)
    await _enforce_auth_rate_limit(client_ip)
    await _enforce_auth_username_rate_limit(username, client_ip)
    await _check_account_lockout(username, client_ip)

    user_stmt = select(UserAccountModel).where(UserAccountModel.username == username).with_for_update()
    user_row = (await db.execute(user_stmt)).scalar_one_or_none()
    is_builtin_admin = username in ("admin", "soc-admin")
    role = user_row.role if user_row else ("admin" if is_builtin_admin else "unknown")
    valid = False

    if is_builtin_admin:
        env_password = settings.soc_admin_password.strip()
        if env_password:
            valid = hmac.compare_digest(
                hashlib.sha256(body.password.strip().encode("utf-8")).digest(),
                hashlib.sha256(env_password.encode("utf-8")).digest(),
            )
        elif user_row is not None:
            valid = verify_password(body.password.strip(), user_row.salt_b64, user_row.password_hash_b64)
        else:
            cred = await db.get(AdminCredentialModel, "primary")
            if not cred:
                verify_password(body.password.strip(), _DUMMY_SALT_B64, _DUMMY_HASH_B64)
                raise HTTPException(status_code=409, detail="Chưa thiết lập mật khẩu quản trị lần đầu.")
            valid = verify_password(body.password.strip(), cred.salt_b64, cred.password_hash_b64)
    else:
        if user_row is None:
            # Cân bằng thời gian xử lý scrypt khi user không tồn tại (chống user enumeration)
            verify_password(body.password.strip(), _DUMMY_SALT_B64, _DUMMY_HASH_B64)
            valid = False
        else:
            valid = verify_password(body.password.strip(), user_row.salt_b64, user_row.password_hash_b64)

    if not valid:
        await _record_login_failure(username, client_ip)
        await _record_username_login_failure(username, client_ip)
        await _write_throttled_login_failure_audit(
            db,
            username=username,
            actor_role=role,
            action="auth_login",
            ip_address=client_ip,
        )
        raise HTTPException(status_code=401, detail=UNIFORM_AUTH_ERROR)

    if user_row and user_row.totp_enabled:
        totp_or_recovery = (body.totp_code or "").strip()
        totp_ok = False
        try:
            plain_totp_secret, needs_reencrypt = decrypt_totp_secret_with_rotation(
                user_row.totp_secret or "",
                settings.totp_encryption_key,
                settings.totp_encryption_keys_previous,
            )
            if needs_reencrypt:
                user_row.totp_secret = encrypt_totp_secret(plain_totp_secret, settings.totp_encryption_key)
                user_row.updated_at = datetime.now(timezone.utc)
        except ValueError:
            plain_totp_secret = ""

        if plain_totp_secret and re.fullmatch(r"[0-9]{6}", totp_or_recovery):
            matched, matched_step = verify_totp_code_with_step(plain_totp_secret, totp_or_recovery)
            if matched and matched_step is not None and matched_step > int(getattr(user_row, "last_used_totp_step", 0) or 0):
                user_row.last_used_totp_step = matched_step
                totp_ok = True
        if not totp_ok and totp_or_recovery:
            rec_ok, remaining_json = verify_and_consume_recovery_code(
                getattr(user_row, "recovery_codes_json", "[]"),
                totp_or_recovery,
            )
            if rec_ok:
                user_row.recovery_codes_json = remaining_json
                totp_ok = True

        if not totp_ok:
            await _record_login_failure(username, client_ip)
            await _record_username_login_failure(username, client_ip)
            await _write_throttled_login_failure_audit(
                db,
                username=username,
                actor_role=role,
                action="auth_login_2fa",
                ip_address=client_ip,
            )
            raise HTTPException(status_code=401, detail=UNIFORM_AUTH_ERROR)
        # Commit consumed TOTP step / recovery code (and any rotated ciphertext) under the FOR UPDATE
        # transaction before releasing the row lock or issuing a bearer token.
        await db.commit()
    elif settings.require_2fa and settings.app_env.strip().lower() == "production":
        await _write_audit_log(
            db,
            actor=username,
            actor_role=role,
            action="auth_login_2fa_required",
            target=username,
            ip_address=client_ip,
            outcome="denied",
        )
        if is_builtin_admin and settings.admin_2fa_bootstrap_required:
            raise HTTPException(
                status_code=403,
                detail="Tài khoản quản trị chưa kích hoạt 2FA. Vui lòng khởi tạo ngoại tuyến trên máy chủ bằng lệnh: python -m app.tools.bootstrap_2fa --user admin",
            )
        tok_ver = int(getattr(user_row, "token_version", 1) or 1) if user_row else 1
        enrollment_token = create_bearer_token(
            username,
            settings.soc_token_secret,
            ttl_seconds=600,
            role=role,
            token_version=tok_ver,
            scope="2fa_enroll",
        )
        return JSONResponse(
            status_code=403,
            content={
                "detail": "Hệ thống production yêu cầu kích hoạt 2FA cho tài khoản này.",
                "enrollment_required": True,
                "enrollment_token": enrollment_token,
                "username": username,
                "role": role,
            },
        )

    await _clear_login_failures(username, client_ip)
    await _mark_known_good_login_ip(username, client_ip)
    await _write_audit_log(
        db,
        actor=username,
        actor_role=role,
        action="auth_login",
        target=username,
        ip_address=client_ip,
        outcome="success",
    )
    tok_ver = int(getattr(user_row, "token_version", 1) or 1) if user_row else 1
    token = create_bearer_token(username, settings.soc_token_secret, role=role, token_version=tok_ver)
    return {"ok": True, "token": token, "username": username, "role": role, "token_version": tok_ver}


@router.post("/api/v1/auth/logout")
async def auth_logout(
    authorization: str | None = Header(default=None),
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(require_viewer_auth),
):
    if authorization and authorization.lower().startswith("bearer "):
        token = _extract_bearer_token(authorization)
        previous = [settings.soc_token_secret_previous] if settings.soc_token_secret_previous.strip() else None
        payload = verify_bearer_token(token, settings.soc_token_secret, previous_secrets=previous)
        if payload and payload.get("jti"):
            await _revoke_token_jti(str(payload["jti"]), float(payload.get("exp", time.time())))
    await _write_audit_log(
        db,
        actor=str(user.get("sub", "unknown")),
        actor_role=str(user.get("role", "viewer")),
        action="auth_logout",
        target=str(user.get("sub", "unknown")),
        ip_address=_safe_client_ip(request),
        details=_audit_details(user),
    )
    return {"ok": True}


@router.post("/api/v1/auth/2fa/setup")
async def setup_2fa(
    body: TotpSetupRequest | None = Body(default=None),
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(require_enrollment_setup_or_viewer_auth),
):
    username = str(user.get("sub", "")).strip()
    role = str(user.get("role", "admin"))
    if not username or username.lower() in _INTERNAL_SERVICE_IDENTITIES:
        raise HTTPException(status_code=400, detail="Định danh nội bộ không hỗ trợ thiết lập TOTP.")
    client_ip = _safe_client_ip(request)
    if client_ip:
        await _reject_if_ip_blocked(client_ip)
    await _check_2fa_lockout(username, client_ip)
    await _enforce_2fa_rate_limit(username, client_ip, db=db, action="auth_2fa_setup", user_role=role)

    row = (
        await db.execute(
            select(UserAccountModel).where(UserAccountModel.username == username).with_for_update()
        )
    ).scalar_one_or_none()
    if row is not None and row.totp_enabled:
        clean_body = body if isinstance(body, TotpSetupRequest) else None
        current_code = (clean_body.current_code if clean_body else None) or ""
        try:
            active_plain, needs_reencrypt = decrypt_totp_secret_with_rotation(
                row.totp_secret or "",
                settings.totp_encryption_key,
                settings.totp_encryption_keys_previous,
            )
            if needs_reencrypt:
                row.totp_secret = encrypt_totp_secret(active_plain, settings.totp_encryption_key)
        except ValueError:
            active_plain = ""
        matched, matched_step = verify_totp_code_with_step(active_plain, current_code)
        if not matched or matched_step is None or matched_step <= int(getattr(row, "last_used_totp_step", 0) or 0):
            await _record_2fa_failure(username, client_ip, db=db, action="auth_2fa_setup", user_role=role)
            raise HTTPException(
                status_code=401,
                detail="Tài khoản đã bật 2FA; cần cung cấp mã TOTP hiện tại hợp lệ để thiết lập lại.",
            )
        row.last_used_totp_step = matched_step

    secret = generate_totp_secret()
    encrypted_pending = encrypt_totp_secret(secret, settings.totp_encryption_key)
    if row is None:
        salt_b64, hash_b64 = hash_password(settings.soc_admin_password.strip() or secrets.token_urlsafe(24))
        row = UserAccountModel(
            username=username,
            role=role,
            salt_b64=salt_b64,
            password_hash_b64=hash_b64,
            totp_secret=None,
            pending_totp_secret=encrypted_pending,
            totp_enabled=False,
        )
        db.add(row)
    else:
        # Giữ nguyên totp_secret và totp_enabled hiện tại cho đến khi xác minh xong bí mật mới
        row.pending_totp_secret = encrypted_pending
        row.updated_at = datetime.now(timezone.utc)

    # Commit pending TOTP secret & consumed step under the FOR UPDATE transaction before issuing tokens.
    await db.commit()

    verify_token: str | None = None
    if user.get("scope") == "2fa_enroll":
        if user.get("jti"):
            await _revoke_token_jti(str(user["jti"]), float(user.get("exp", time.time() + 600)))
        tok_ver = int(getattr(row, "token_version", 1) or 1)
        verify_token = create_bearer_token(
            username,
            settings.soc_token_secret,
            ttl_seconds=600,
            role=role,
            token_version=tok_ver,
            scope="2fa_verify",
        )

    await _write_audit_log(
        db,
        actor=username,
        actor_role=role,
        action="auth_2fa_setup",
        target=username,
        ip_address=client_ip,
        details=_audit_details(user),
    )
    response_body: dict = {
        "ok": True,
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, username),
        "totp_enabled": bool(row.totp_enabled),
    }
    if verify_token:
        response_body["verify_token"] = verify_token
    return response_body


@router.post("/api/v1/auth/2fa/verify")
async def verify_2fa(
    body: TotpVerifyRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(require_enrollment_verify_or_viewer_auth),
):
    username = str(user.get("sub", "")).strip()
    role = str(user.get("role", "admin"))
    if not username or username.lower() in _INTERNAL_SERVICE_IDENTITIES:
        raise HTTPException(status_code=400, detail="Định danh nội bộ không hỗ trợ xác minh TOTP.")
    client_ip = _safe_client_ip(request)
    if client_ip:
        await _reject_if_ip_blocked(client_ip)
    await _check_2fa_lockout(username, client_ip)
    await _enforce_2fa_rate_limit(username, client_ip, db=db, action="auth_2fa_verify", user_role=role)

    row = (
        await db.execute(
            select(UserAccountModel).where(UserAccountModel.username == username).with_for_update()
        )
    ).scalar_one_or_none()
    target_encrypted = (getattr(row, "pending_totp_secret", None) or getattr(row, "totp_secret", None)) if row else None
    if not row or not target_encrypted:
        raise HTTPException(status_code=400, detail="Chưa khởi tạo bí mật 2FA cho tài khoản.")
    try:
        plain_secret, _ = decrypt_totp_secret_with_rotation(
            target_encrypted,
            settings.totp_encryption_key,
            settings.totp_encryption_keys_previous,
        )
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Không thể giải mã bí mật 2FA đã lưu.") from exc

    matched, matched_step = verify_totp_code_with_step(plain_secret, body.code)
    if not matched or matched_step is None or matched_step <= int(getattr(row, "last_used_totp_step", 0) or 0):
        await _record_2fa_failure(username, client_ip, db=db, action="auth_2fa_verify", user_role=role)
        raise HTTPException(status_code=401, detail="Mã TOTP không khớp, đã được sử dụng hoặc đã hết hạn.")

    if user.get("scope") in ("2fa_enroll", "2fa_verify") and user.get("jti"):
        await _revoke_token_jti(str(user["jti"]), float(user.get("exp", time.time() + 600)))

    recovery_codes, recovery_hashes_json = generate_recovery_codes(8)
    row.totp_secret = encrypt_totp_secret(plain_secret, settings.totp_encryption_key)
    row.pending_totp_secret = None
    row.totp_enabled = True
    row.last_used_totp_step = matched_step
    row.recovery_codes_json = recovery_hashes_json
    row.token_version = int(getattr(row, "token_version", 1) or 1) + 1
    row.updated_at = datetime.now(timezone.utc)
    # Commit consumed TOTP step, active secret, recovery codes and token_version under FOR UPDATE lock.
    await db.commit()
    await _clear_2fa_failures(username, client_ip)
    await _clear_known_good_login_ips(username)
    await _write_audit_log(
        db,
        actor=username,
        actor_role=role,
        action="auth_2fa_verified",
        target=username,
        ip_address=client_ip,
        details=_audit_details(user),
    )
    full_token = create_bearer_token(
        username,
        settings.soc_token_secret,
        role=role,
        token_version=int(row.token_version),
    )
    return {
        "ok": True,
        "totp_enabled": True,
        "recovery_codes": recovery_codes,
        "token": full_token,
        "username": username,
        "role": role,
        "token_version": int(row.token_version),
    }


@router.post("/api/v1/auth/ws-ticket")
async def create_ws_ticket(_user: dict = Depends(require_viewer_auth)):
    now = time.time()
    ticket = secrets.token_urlsafe(24)
    try:
        await runtime.redis_client.setex(f"sentinel:wsticket:{ticket}", 30, "1")
    except redis.RedisError as exc:
        logger.warning("Redis WS ticket store fallback activated: %s", exc)
        _prune_expiring_dict(ws_tickets_fallback, MAX_FALLBACK_TICKETS, now)
        ws_tickets_fallback[ticket] = now + 30.0
    return {"ticket": ticket, "expires_in": 30}




@router.get("/api/v1/users")
async def list_users(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    rows = (await db.execute(select(UserAccountModel).order_by(UserAccountModel.username))).scalars().all()
    return [
        {
            "username": u.username,
            "role": u.role,
            "totp_enabled": bool(u.totp_enabled),
            "created_at": u.created_at.isoformat(),
            "updated_at": u.updated_at.isoformat(),
        }
        for u in rows
    ]


def _validate_strong_password(raw_password: str) -> str:
    clean = (raw_password or "").strip()
    if len(clean) < 10 or clean.lower() in INSECURE_PLACEHOLDERS:
        raise HTTPException(
            status_code=400,
            detail="Mật khẩu phải dài ít nhất 10 ký tự và không dùng giá trị mặc định yếu.",
        )
    return clean


async def _count_admin_users(db: AsyncSession) -> int:
    rows = (await db.execute(select(UserAccountModel))).scalars().all()
    return sum(1 for u in rows if getattr(u, "role", None) == "admin")


@router.post("/api/v1/auth/password")
async def change_own_password(
    body: SelfPasswordChangeRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(require_viewer_auth),
):
    username = str(user.get("sub", "")).strip()
    if not username or username.lower() in _INTERNAL_SERVICE_IDENTITIES:
        raise HTTPException(status_code=400, detail="Định danh nội bộ không hỗ trợ đổi mật khẩu.")
    if username in ("admin", "soc-admin") and settings.soc_admin_password.strip():
        raise HTTPException(
            status_code=409,
            detail="Mật khẩu tài khoản quản trị mặc định được quản lý qua biến môi trường SOC_ADMIN_PASSWORD; hãy đổi ở cấu hình triển khai.",
        )
    row = await db.get(UserAccountModel, username)
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng.")
    if not verify_password(body.old_password.strip(), row.salt_b64, row.password_hash_b64):
        raise HTTPException(status_code=401, detail="Mật khẩu hiện tại không chính xác.")
    clean_new = _validate_strong_password(body.new_password)
    salt_b64, hash_b64 = hash_password(clean_new)
    row.salt_b64 = salt_b64
    row.password_hash_b64 = hash_b64
    row.token_version = int(getattr(row, "token_version", 1) or 1) + 1
    row.updated_at = datetime.now(timezone.utc)
    await _clear_known_good_login_ips(username)
    await _write_audit_log(
        db,
        actor=username,
        actor_role=str(user.get("role", "viewer")),
        action="auth_password_change",
        target=username,
        ip_address=_safe_client_ip(request),
        details=_audit_details(user),
    )
    return {"ok": True, "username": username}


@router.post("/api/v1/users")
async def create_user(
    body: UserCreateRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    clean_user = body.username.strip()
    if clean_user.lower() in _INTERNAL_SERVICE_IDENTITIES:
        raise HTTPException(
            status_code=400,
            detail="Không thể tạo tài khoản trùng với định danh dịch vụ nội bộ.",
        )
    existing = await db.get(UserAccountModel, clean_user)
    if existing:
        raise HTTPException(status_code=409, detail="Tên người dùng đã tồn tại.")
    clean_password = _validate_strong_password(body.password)
    salt_b64, hash_b64 = hash_password(clean_password)
    db.add(
        UserAccountModel(
            username=clean_user,
            role=body.role,
            salt_b64=salt_b64,
            password_hash_b64=hash_b64,
            token_version=1,
        )
    )
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="user_create",
        target=clean_user,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin, {"role": body.role}),
    )
    return {"ok": True, "username": clean_user, "role": body.role}


@router.patch("/api/v1/users/{username}")
async def update_user_role(
    username: str,
    body: UserRolePatchRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    clean_user = username.strip()
    existing = await db.get(UserAccountModel, clean_user)
    if not existing:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng.")
    if body.role != "admin" and clean_user in ("admin", "soc-admin"):
        raise HTTPException(status_code=400, detail="Không thể hạ quyền tài khoản quản trị mặc định.")
    if existing.role == "admin" and body.role != "admin":
        if await _count_admin_users(db) <= 1:
            raise HTTPException(status_code=400, detail="Không thể hạ quyền quản trị viên cuối cùng của hệ thống.")
    existing.role = body.role
    existing.token_version = int(getattr(existing, "token_version", 1) or 1) + 1
    existing.updated_at = datetime.now(timezone.utc)
    await _clear_known_good_login_ips(clean_user)
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="user_role_update",
        target=clean_user,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin, {"role": body.role}),
    )
    return {"ok": True, "username": clean_user, "role": body.role}


@router.post("/api/v1/users/{username}/password")
async def reset_user_password(
    username: str,
    body: UserPasswordResetRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    clean_user = username.strip()
    if clean_user in ("admin", "soc-admin") and settings.soc_admin_password.strip():
        raise HTTPException(
            status_code=409,
            detail="Mật khẩu tài khoản quản trị mặc định được quản lý qua biến môi trường SOC_ADMIN_PASSWORD; hãy đổi ở cấu hình triển khai.",
        )
    existing = await db.get(UserAccountModel, clean_user)
    if not existing:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng.")
    clean_password = _validate_strong_password(body.password)
    salt_b64, hash_b64 = hash_password(clean_password)
    existing.salt_b64 = salt_b64
    existing.password_hash_b64 = hash_b64
    existing.token_version = int(getattr(existing, "token_version", 1) or 1) + 1
    existing.updated_at = datetime.now(timezone.utc)
    await _clear_known_good_login_ips(clean_user)
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="user_password_reset",
        target=clean_user,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin),
    )
    return {"ok": True, "username": clean_user}


@router.delete("/api/v1/users/{username}")
async def delete_user(
    username: str,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    clean_user = username.strip()
    if clean_user in ("admin", "soc-admin"):
        raise HTTPException(status_code=400, detail="Không thể xóa tài khoản quản trị mặc định.")
    existing = await db.get(UserAccountModel, clean_user)
    if not existing:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng.")
    if existing.role == "admin" and await _count_admin_users(db) <= 1:
        raise HTTPException(status_code=400, detail="Không thể xóa quản trị viên cuối cùng của hệ thống.")
    existing.token_version = int(getattr(existing, "token_version", 1) or 1) + 1
    await _clear_known_good_login_ips(clean_user)
    await db.delete(existing)
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="user_delete",
        target=clean_user,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin),
    )
    return {"ok": True, "username": clean_user}



