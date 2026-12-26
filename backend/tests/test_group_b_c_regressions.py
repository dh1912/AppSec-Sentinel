"""Regression tests for Group B (auth/2FA/password/known-good IP) and Group C (detector)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import security_harness  # noqa: F401
from fastapi import HTTPException

from app import runtime
from app.core.config import settings
from app.core.db import UserAccountModel
from app.core.security import (
    _compute_totp_at,
    create_bearer_token,
    hash_password,
    sign_bff_request,
    verify_bearer_token,
)
from app.deps import (
    SelfPasswordChangeRequest,
    TotpSetupRequest,
    TotpVerifyRequest,
    UserPasswordResetRequest,
    UserRolePatchRequest,
    _clear_known_good_login_ips,
    _enforce_auth_username_rate_limit,
    _is_known_good_login_ip,
    _mark_known_good_login_ip,
    require_fim_or_admin_auth,
    require_viewer_auth,
)
from app.deps.auth import (
    known_good_login_ips_fallback,
    require_enrollment_or_viewer_auth,
    require_enrollment_setup_or_viewer_auth,
    require_enrollment_verify_or_viewer_auth,
)
from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache
from app.routers import auth as auth_router
from app.tools.bootstrap_2fa import bootstrap_user_2fa


def _make_fake_request(
    *,
    method: str = "POST",
    path: str = "/api/v1/auth/login",
    client_ip: str = "203.0.113.55",
    headers: dict[str, str] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        method=method,
        url=SimpleNamespace(path=path, query=""),
        client=SimpleNamespace(host=client_ip),
        headers=headers or {},
    )


class _InMemoryUserDB:
    def __init__(self, users: dict[str, UserAccountModel] | None = None):
        self.users: dict[str, UserAccountModel] = dict(users or {})
        self.added: list[object] = []

    async def get(self, model, key):
        if model is UserAccountModel:
            return self.users.get(key)
        return None

    def add(self, obj):
        self.added.append(obj)
        if isinstance(obj, UserAccountModel):
            self.users[obj.username] = obj

    async def delete(self, obj):
        if isinstance(obj, UserAccountModel):
            self.users.pop(obj.username, None)

    async def execute(self, stmt):
        rows = list(self.users.values())
        matched_user = None
        clauses = getattr(stmt, "where_clauses", None) or []
        for clause in clauses:
            if isinstance(clause, tuple) and len(clause) == 2 and clause[0] == "eq":
                matched_user = self.users.get(clause[1])
                rows = [matched_user] if matched_user is not None else []
                break
        scalars = MagicMock()
        scalars.all = lambda: rows
        res = MagicMock()
        res.scalars = lambda: scalars
        res.scalar_one_or_none = lambda: (matched_user if clauses else (rows[0] if len(rows) == 1 else None))
        return res

    async def commit(self):
        return None

    async def refresh(self, _obj):
        return None


def _make_redis_mock():
    store: dict[str, str] = {}
    zsets: dict[str, list[tuple[str, float]]] = {}

    r = MagicMock()

    async def _exists(key: str) -> int:
        return 1 if key in store else 0

    async def _setex(key: str, ttl: int, val: str):
        store[key] = val
        return True

    async def _set(key: str, val: str, nx: bool = False, ex: int | None = None):
        if nx and key in store:
            return None
        store[key] = val
        return True

    async def _delete(*keys: str):
        for k in keys:
            store.pop(k, None)

    async def _scan_iter(match: str = "*"):
        prefix = match.rstrip("*")
        for k in list(store.keys()):
            if k.startswith(prefix):
                yield k

    async def _zcount(key: str, _min_s: str, _max_s: str) -> int:
        return len(zsets.get(key, []))

    async def _eval(*_args, **_kwargs):
        return 1

    async def _incr(_key: str) -> int:
        return 1

    async def _expire(_key: str, _ttl: int):
        return True

    r.exists = AsyncMock(side_effect=_exists)
    r.setex = AsyncMock(side_effect=_setex)
    r.set = AsyncMock(side_effect=_set)
    r.delete = AsyncMock(side_effect=_delete)
    r.scan_iter = _scan_iter
    r.zcount = AsyncMock(side_effect=_zcount)
    r.eval = AsyncMock(side_effect=_eval)
    r.incr = AsyncMock(side_effect=_incr)
    r.expire = AsyncMock(side_effect=_expire)
    r._store = store
    r._zsets = zsets
    return r


def _build_default_rules():
    specs = [
        ("RULE-SQLI-01", "SQL Injection", "SQLi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-XSS-01", "Cross-Site Scripting", "XSS", "High", 30, 5, "enforce", True, True),
        ("RULE-CMDI-01", "OS Command Injection", "CMDi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-TRAV-01", "Path Traversal", "Path Traversal", "High", 60, 5, "enforce", True, True),
        ("RULE-SSRF-01", "SSRF", "SSRF", "Critical", 60, 5, "enforce", True, True),
        ("RULE-NOSQLI-01", "NoSQLi", "NoSQLi", "High", 60, 5, "detect_only", False, False),
        ("RULE-SSTI-01", "SSTI", "SSTI", "Critical", 60, 5, "detect_only", False, False),
    ]
    return [
        SimpleNamespace(
            id=rid,
            name=name,
            attack_type=atype,
            threshold_value=1,
            window_seconds=1,
            severity=sev,
            enabled=True,
            auto_block=ab,
            block_request=br,
            block_ttl_minutes=ttl,
            mode=mode,
            anomaly_threshold=thr,
        )
        for rid, name, atype, sev, ttl, thr, mode, ab, br in specs
    ]


class GroupBAuthRegressions(unittest.TestCase):
    def setUp(self):
        known_good_login_ips_fallback.clear()

    def tearDown(self):
        known_good_login_ips_fallback.clear()

    def test_b1_require_fim_or_admin_auth_enforces_db_token_version(self):
        salt, h = hash_password("AdminStrong!2026")
        admin_user = UserAccountModel(
            username="admin",
            role="admin",
            salt_b64=salt,
            password_hash_b64=h,
            token_version=3,
        )
        db = _InMemoryUserDB({"admin": admin_user})
        redis_mock = _make_redis_mock()

        stale_tok = create_bearer_token("admin", settings.soc_token_secret, role="admin", token_version=2)
        valid_tok = create_bearer_token("admin", settings.soc_token_secret, role="admin", token_version=3)

        async def run():
            with patch.object(runtime, "redis_client", redis_mock):
                with self.assertRaises(HTTPException) as ctx:
                    await require_fim_or_admin_auth(
                        request=_make_fake_request(path="/api/v1/fim/scan"),
                        x_fim_token=None,
                        authorization=f"Bearer {stale_tok}",
                        db=db,
                    )
                self.assertEqual(ctx.exception.status_code, 401)

                res = await require_fim_or_admin_auth(
                    request=_make_fake_request(path="/api/v1/fim/scan"),
                    x_fim_token=None,
                    authorization=f"Bearer {valid_tok}",
                    db=db,
                )
                self.assertEqual(res, "admin")

        asyncio.run(run())

    def test_b1_username_rate_limit_uses_single_zcount_path(self):
        redis_mock = _make_redis_mock()

        async def run():
            with patch.object(runtime, "redis_client", redis_mock):
                await _enforce_auth_username_rate_limit("analyst1", "203.0.113.9")
            self.assertEqual(redis_mock.zcount.await_count, 1)

        asyncio.run(run())

    def test_b2_enrollment_flow_and_scope_restriction(self):
        salt, h = hash_password("AnalystPass!2026")
        analyst = UserAccountModel(
            username="analyst_e2e",
            role="analyst",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        db = _InMemoryUserDB({"analyst_e2e": analyst})
        redis_mock = _make_redis_mock()

        async def run():
            with (
                patch.object(runtime, "redis_client", redis_mock),
                patch.object(settings, "app_env", "production"),
                patch.object(settings, "require_2fa", True),
                patch.object(settings, "totp_encryption_key", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
            ):
                resp = await auth_router.auth_login(
                    SimpleNamespace(username="analyst_e2e", password="AnalystPass!2026", totp_code=None),
                    _make_fake_request(client_ip="203.0.113.77"),
                    db=db,
                )
                self.assertEqual(resp.status_code, 403)
                body = json.loads(resp.body.decode("utf-8")) if hasattr(resp, "body") else resp.content
                self.assertTrue(body["enrollment_required"])
                enroll_token = body["enrollment_token"]

                # Enrollment token MUST be rejected on regular viewer/events endpoints (403)
                with self.assertRaises(HTTPException) as rej:
                    await require_viewer_auth(
                        request=_make_fake_request(method="GET", path="/api/v1/events"),
                        authorization=f"Bearer {enroll_token}",
                        x_service_token=None,
                        x_bff_key_id=None,
                        x_bff_timestamp=None,
                        x_bff_nonce=None,
                        x_bff_signature=None,
                        x_acting_user=None,
                        x_acting_role=None,
                        db=db,
                    )
                self.assertEqual(rej.exception.status_code, 403)

                # Enrollment token MUST work once for /auth/2fa/setup, then its jti is revoked
                enroll_claims = await require_enrollment_setup_or_viewer_auth(
                    request=_make_fake_request(path="/api/v1/auth/2fa/setup"),
                    authorization=f"Bearer {enroll_token}",
                    x_service_token=None,
                    x_bff_key_id=None,
                    x_bff_timestamp=None,
                    x_bff_nonce=None,
                    x_bff_signature=None,
                    x_acting_user=None,
                    x_acting_role=None,
                    x_acting_ver=None,
                    db=db,
                )
                setup_res = await auth_router.setup_2fa(
                    body=TotpSetupRequest(),
                    request=_make_fake_request(path="/api/v1/auth/2fa/setup", client_ip="203.0.113.77"),
                    db=db,
                    user=enroll_claims,
                )
                self.assertTrue(setup_res["ok"])
                self.assertIn("verify_token", setup_res)
                verify_token = setup_res["verify_token"]

                # Reusing enrollment_token a second time MUST be rejected (401 revoked)
                with self.assertRaises(HTTPException) as reuse_ctx:
                    await require_enrollment_setup_or_viewer_auth(
                        request=_make_fake_request(path="/api/v1/auth/2fa/setup"),
                        authorization=f"Bearer {enroll_token}",
                        x_service_token=None,
                        x_bff_key_id=None,
                        x_bff_timestamp=None,
                        x_bff_nonce=None,
                        x_bff_signature=None,
                        x_acting_user=None,
                        x_acting_role=None,
                        x_acting_ver=None,
                        db=db,
                    )
                self.assertEqual(reuse_ctx.exception.status_code, 401)

                # verify_token MUST NOT work at /auth/2fa/setup (403)
                with self.assertRaises(HTTPException) as verify_on_setup_ctx:
                    await require_enrollment_setup_or_viewer_auth(
                        request=_make_fake_request(path="/api/v1/auth/2fa/setup"),
                        authorization=f"Bearer {verify_token}",
                        x_service_token=None,
                        x_bff_key_id=None,
                        x_bff_timestamp=None,
                        x_bff_nonce=None,
                        x_bff_signature=None,
                        x_acting_user=None,
                        x_acting_role=None,
                        x_acting_ver=None,
                        db=db,
                    )
                self.assertEqual(verify_on_setup_ctx.exception.status_code, 403)

                verify_claims = await require_enrollment_verify_or_viewer_auth(
                    request=_make_fake_request(path="/api/v1/auth/2fa/verify"),
                    authorization=f"Bearer {verify_token}",
                    x_service_token=None,
                    x_bff_key_id=None,
                    x_bff_timestamp=None,
                    x_bff_nonce=None,
                    x_bff_signature=None,
                    x_acting_user=None,
                    x_acting_role=None,
                    x_acting_ver=None,
                    db=db,
                )
                code = _compute_totp_at(setup_res["secret"], int(time.time() // 30))
                verify_res = await auth_router.verify_2fa(
                    body=TotpVerifyRequest(code=code),
                    request=_make_fake_request(path="/api/v1/auth/2fa/verify", client_ip="203.0.113.77"),
                    db=db,
                    user=verify_claims,
                )
                self.assertTrue(verify_res["totp_enabled"])
                self.assertEqual(len(verify_res["recovery_codes"]), 8)
                self.assertEqual(verify_res["token_version"], 2)
                decoded = verify_bearer_token(verify_res["token"], settings.soc_token_secret)
                self.assertIsNotNone(decoded)
                self.assertNotEqual(decoded.get("scope"), "2fa_enroll")

        asyncio.run(run())

    def test_item2_2fa_rate_limit_lockout_and_admin_bootstrap_required(self):
        salt, h = hash_password("AdminStrong!2026")
        admin_user = UserAccountModel(
            username="admin",
            role="admin",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        analyst = UserAccountModel(
            username="analyst_rl",
            role="analyst",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        db = _InMemoryUserDB({"admin": admin_user, "analyst_rl": analyst})
        redis_mock = _make_redis_mock()
        # Simulate real Redis rate-limit counter and incr/lockout state
        eval_counts: dict[str, int] = {}
        incr_counts: dict[str, int] = {}

        async def _eval_rl(_script, _nkeys, key, _now, _cutoff, limit_s, _member, _ttl):
            c = eval_counts.get(key, 0)
            if c >= int(limit_s):
                return 0
            eval_counts[key] = c + 1
            return 1

        async def _incr_rl(key):
            incr_counts[key] = incr_counts.get(key, 0) + 1
            return incr_counts[key]

        redis_mock.eval = AsyncMock(side_effect=_eval_rl)
        redis_mock.incr = AsyncMock(side_effect=_incr_rl)

        async def run():
            with (
                patch.object(runtime, "redis_client", redis_mock),
                patch.object(settings, "app_env", "production"),
                patch.object(settings, "require_2fa", True),
                patch.object(settings, "admin_2fa_bootstrap_required", True),
                patch.object(settings, "soc_admin_password", "AdminStrong!2026"),
                patch.object(settings, "totp_encryption_key", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
                patch.object(settings, "auth_rate_limit_per_user_per_min", 2),
                patch.object(settings, "account_lockout_threshold", 2),
            ):
                # 1. Admin without 2FA in production MUST get 403 bootstrap instruction (no enrollment_token)
                with self.assertRaises(HTTPException) as adm_ctx:
                    await auth_router.auth_login(
                        SimpleNamespace(username="admin", password="AdminStrong!2026", totp_code=None),
                        _make_fake_request(client_ip="203.0.113.80"),
                        db=db,
                    )
                self.assertEqual(adm_ctx.exception.status_code, 403)
                self.assertIn("bootstrap_2fa", str(adm_ctx.exception.detail))

                with self.assertRaises(HTTPException) as soc_adm_ctx:
                    await auth_router.auth_login(
                        SimpleNamespace(username="soc-admin", password="AdminStrong!2026", totp_code=None),
                        _make_fake_request(client_ip="203.0.113.80"),
                        db=db,
                    )
                self.assertEqual(soc_adm_ctx.exception.status_code, 403)
                self.assertIn("bootstrap_2fa", str(soc_adm_ctx.exception.detail))

                # 2. Setup 2FA once, then exceed rate limit (limit=2) -> 429 + audit log
                setup_user = {"sub": "analyst_rl", "role": "analyst"}
                await auth_router.setup_2fa(
                    body=TotpSetupRequest(),
                    request=_make_fake_request(path="/api/v1/auth/2fa/setup", client_ip="203.0.113.81"),
                    db=db,
                    user=setup_user,
                )
                await auth_router.setup_2fa(
                    body=TotpSetupRequest(),
                    request=_make_fake_request(path="/api/v1/auth/2fa/setup", client_ip="203.0.113.81"),
                    db=db,
                    user=setup_user,
                )
                with self.assertRaises(HTTPException) as rl_ctx:
                    await auth_router.setup_2fa(
                        body=TotpSetupRequest(),
                        request=_make_fake_request(path="/api/v1/auth/2fa/setup", client_ip="203.0.113.81"),
                        db=db,
                        user=setup_user,
                    )
                self.assertEqual(rl_ctx.exception.status_code, 429)
                self.assertTrue(
                    any(getattr(obj, "action", None) == "auth_2fa_setup_rate_limited" for obj in db.added)
                )

                # 3. Wrong TOTP verify attempts reach lockout threshold (2) -> next attempt gets 423 + audit log
                eval_counts.clear()
                for _ in range(2):
                    with self.assertRaises(HTTPException) as bad_totp:
                        await auth_router.verify_2fa(
                            body=TotpVerifyRequest(code="000000"),
                            request=_make_fake_request(path="/api/v1/auth/2fa/verify", client_ip="203.0.113.82"),
                            db=db,
                            user=setup_user,
                        )
                    self.assertEqual(bad_totp.exception.status_code, 401)
                self.assertTrue(
                    any(getattr(obj, "action", None) == "auth_2fa_verify_lockout" for obj in db.added)
                )
                with self.assertRaises(HTTPException) as lock_ctx:
                    await auth_router.verify_2fa(
                        body=TotpVerifyRequest(code="000000"),
                        request=_make_fake_request(path="/api/v1/auth/2fa/verify", client_ip="203.0.113.82"),
                        db=db,
                        user=setup_user,
                    )
                self.assertEqual(lock_ctx.exception.status_code, 423)

        asyncio.run(run())

    def test_b2_internal_identity_rejected_and_bff_acting_user_allowed(self):
        salt, h = hash_password("OldStrongPass!2026")
        op = UserAccountModel(
            username="ops_user",
            role="analyst",
            salt_b64=salt,
            password_hash_b64=h,
            token_version=1,
        )
        db = _InMemoryUserDB({"ops_user": op})
        redis_mock = _make_redis_mock()

        async def run():
            with (
                patch.object(runtime, "redis_client", redis_mock),
                patch.object(settings, "bff_service_token", "svc-test-token-0123456789abcdef"),
                patch.object(settings, "bff_key_id", "current"),
                patch.object(settings, "soc_admin_password", ""),
            ):
                # Internal service identity must be rejected (400)
                with self.assertRaises(HTTPException) as ctx1:
                    await auth_router.setup_2fa(
                        body=TotpSetupRequest(),
                        request=_make_fake_request(path="/api/v1/auth/2fa/setup"),
                        db=db,
                        user={"sub": "express-ws-bridge", "role": "viewer", "service": True},
                    )
                self.assertEqual(ctx1.exception.status_code, 400)

                with self.assertRaises(HTTPException) as ctx2:
                    await auth_router.change_own_password(
                        body=SelfPasswordChangeRequest(old_password="OldStrongPass!2026", new_password="NewStrongPass!2026"),
                        request=_make_fake_request(path="/api/v1/auth/password"),
                        db=db,
                        user={"sub": "express-ws-bridge", "role": "viewer", "service": True},
                    )
                self.assertEqual(ctx2.exception.status_code, 400)

                # Signed BFF acting user MUST be allowed to change own password
                pw_res = await auth_router.change_own_password(
                    body=SelfPasswordChangeRequest(old_password="OldStrongPass!2026", new_password="NewStrongPass!2026"),
                    request=_make_fake_request(path="/api/v1/auth/password"),
                    db=db,
                    user={"sub": "ops_user", "role": "analyst", "service": True, "auth_mode": "bff_hmac"},
                )
                self.assertTrue(pw_res["ok"])
                self.assertEqual(op.token_version, 2)

                # Verify BFF signing helper remains callable for completeness
                sig = sign_bff_request(
                    "svc-test-token-0123456789abcdef",
                    "POST",
                    "/api/v1/auth/password",
                    hashlib.sha256(b"{}").hexdigest(),
                    1700000000,
                    "a" * 32,
                    "ops_user",
                    "analyst",
                    "current",
                )
                self.assertEqual(len(sig), 64)

        asyncio.run(run())

    def test_b2_bootstrap_2fa_cli_enables_totp(self):
        salt, h = hash_password("AdminStrong!2026")
        admin = UserAccountModel(
            username="admin",
            role="admin",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        db = _InMemoryUserDB({"admin": admin})

        async def run():
            with patch.object(settings, "totp_encryption_key", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="):
                out = await bootstrap_user_2fa(db, "admin")
                self.assertTrue(admin.totp_enabled)
                self.assertEqual(len(out["recovery_codes"]), 8)
                self.assertEqual(admin.token_version, 2)

        asyncio.run(run())

    def test_b3_builtin_admin_password_change_returns_409_when_env_set(self):
        salt, h = hash_password("EnvManaged!2026")
        admin = UserAccountModel(
            username="admin",
            role="admin",
            salt_b64=salt,
            password_hash_b64=h,
            token_version=4,
        )
        db = _InMemoryUserDB({"admin": admin})
        redis_mock = _make_redis_mock()

        async def run():
            with (
                patch.object(runtime, "redis_client", redis_mock),
                patch.object(settings, "soc_admin_password", "EnvManaged!2026"),
            ):
                with self.assertRaises(HTTPException) as c1:
                    await auth_router.change_own_password(
                        body=SelfPasswordChangeRequest(old_password="EnvManaged!2026", new_password="AnotherStrong!2026"),
                        request=_make_fake_request(path="/api/v1/auth/password"),
                        db=db,
                        user={"sub": "admin", "role": "admin"},
                    )
                self.assertEqual(c1.exception.status_code, 409)
                self.assertEqual(admin.token_version, 4)

                with self.assertRaises(HTTPException) as c2:
                    await auth_router.reset_user_password(
                        username="soc-admin",
                        body=UserPasswordResetRequest(password="AnotherStrong!2026"),
                        request=_make_fake_request(path="/api/v1/users/soc-admin/password"),
                        db=db,
                        _admin={"sub": "admin", "role": "admin"},
                    )
                self.assertEqual(c2.exception.status_code, 409)
                self.assertEqual(admin.token_version, 4)

        asyncio.run(run())

    def test_b4_known_good_ip_ttl_trusted_proxy_and_clearing(self):
        redis_mock = _make_redis_mock()
        salt, h = hash_password("UserStrong!2026")
        user_a = UserAccountModel(
            username="alice",
            role="analyst",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        user_b = UserAccountModel(
            username="admin",
            role="admin",
            salt_b64=salt,
            password_hash_b64=h,
            totp_enabled=False,
            token_version=1,
        )
        db = _InMemoryUserDB({"alice": user_a, "admin": user_b})

        async def run():
            with (
                patch.object(runtime, "redis_client", redis_mock),
                patch.object(settings, "trusted_proxies", ["172.28.0.14/32"]),
                patch.object(settings, "known_good_ip_ttl_hours", 24),
                patch.object(settings, "app_env", "production"),
                patch.object(settings, "require_2fa", True),
                patch.object(settings, "totp_encryption_key", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
            ):
                # (a) Default TTL is 24h
                await _mark_known_good_login_ip("alice", "203.0.113.10")
                redis_mock.setex.assert_awaited_with("sentinel:known_ok_ip:alice:203.0.113.10", 86400, "1")
                self.assertTrue(await _is_known_good_login_ip("alice", "203.0.113.10"))

                # (c) Trusted proxy / BFF IP is never marked or trusted
                await _mark_known_good_login_ip("alice", "172.28.0.14")
                self.assertFalse(await _is_known_good_login_ip("alice", "172.28.0.14"))

                # (b) Not marked when login only passed password (2FA enrollment required)
                await _clear_known_good_login_ips("alice")
                resp = await auth_router.auth_login(
                    SimpleNamespace(username="alice", password="UserStrong!2026", totp_code=None),
                    _make_fake_request(client_ip="203.0.113.22"),
                    db=db,
                )
                self.assertEqual(resp.status_code, 403)
                self.assertFalse(await _is_known_good_login_ip("alice", "203.0.113.22"))

                # (d) Cleared on role change / password reset / delete
                await _mark_known_good_login_ip("alice", "203.0.113.10")
                await auth_router.update_user_role(
                    username="alice",
                    body=UserRolePatchRequest(role="viewer"),
                    request=_make_fake_request(path="/api/v1/users/alice"),
                    db=db,
                    _admin={"sub": "admin", "role": "admin"},
                )
                self.assertFalse(await _is_known_good_login_ip("alice", "203.0.113.10"))

                await _mark_known_good_login_ip("alice", "203.0.113.10")
                await auth_router.reset_user_password(
                    username="alice",
                    body=UserPasswordResetRequest(password="NewAlicePass!2026"),
                    request=_make_fake_request(path="/api/v1/users/alice/password"),
                    db=db,
                    _admin={"sub": "admin", "role": "admin"},
                )
                self.assertFalse(await _is_known_good_login_ip("alice", "203.0.113.10"))

                await _mark_known_good_login_ip("alice", "203.0.113.10")
                await auth_router.delete_user(
                    username="alice",
                    request=_make_fake_request(path="/api/v1/users/alice"),
                    db=db,
                    _admin={"sub": "admin", "role": "admin"},
                )
                self.assertFalse(await _is_known_good_login_ip("alice", "203.0.113.10"))

        asyncio.run(run())


class GroupCDetectorRegressions(unittest.TestCase):
    def test_c1_missed_payloads_detected_and_prose_exempt(self):
        invalidate_rules_cache()
        engine = DetectionEngine(MagicMock())
        rules = {r.id: r for r in _build_default_rules()}

        must_detect = [
            ("GET", "/api/v1/search", "q=' || (SELECT 1 FROM dual) --", "SQLi"),
            ("GET", "/api/v1/users", "id=1 AND (SELECT 1 FROM users LIMIT 1)=1", "SQLi"),
            ("POST", "/api/v1/comment", '{"html":"<style>@import \'http://evil\';</style>"}', "XSS"),
            ("POST", "/api/v1/comment", '{"html":"<style>div{width:expression(alert(1))}</style>"}', "XSS"),
            ("POST", "/api/v1/comment", '{"html":"<style>body{background:url(javascript:alert(1))}</style>"}', "XSS"),
            ("POST", "/api/v1/profile", '{"avatar":"http://10.0.0.1/admin"}', "SSRF"),
            ("GET", "/api/v1/preview", "image=http://169.254.169.254/latest/meta-data/", "SSRF"),
        ]
        for method, endpoint, payload, expected_type in must_detect:
            rule, pat, _score = engine._match_signatures_sync(
                rules,
                HttpLogInput(source_ip="198.51.100.1", method=method, endpoint=endpoint, payload=payload),
            )
            self.assertIsNotNone(rule, f"Expected {expected_type} detection for {payload!r}")
            self.assertEqual(rule.attack_type, expected_type, f"Wrong rule for {payload!r}: {pat}")

        must_allow = [
            ("POST", "/api/v1/docs", '{"note":"Open http://10.0.0.5:8080/health only inside the VPC."}'),
            ("POST", "/api/v1/docs", '{"note":"Click Save and (select an item from the menu)."}'),
            ("POST", "/api/v1/docs", '{"css":"<style>h1 { color: blue; }</style>"}'),
            ("POST", "/api/v1/audit", '{"_id":{"$oid":"507f1f77bcf86cd799439011"}}'),
            ("POST", "/api/v1/audit", '{"createdAt":{"$date":"2026-12-01T00:00:00Z"}}'),
        ]
        for method, endpoint, payload in must_allow:
            rule, pat, _score = engine._match_signatures_sync(
                rules,
                HttpLogInput(source_ip="203.0.113.1", method=method, endpoint=endpoint, payload=payload),
            )
            self.assertIsNone(rule, f"Unexpected FP {pat!r} for benign payload {payload!r}")


if __name__ == "__main__":
    unittest.main()
