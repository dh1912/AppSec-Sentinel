"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    AttackEventModel,
    AuditLogModel,
    BaseSecurityTestCase,
    DetectionRuleModel,
    FirewallEnforcer,
    HTTPException,
    HttpSecurityCollectorMiddleware,
    MagicMock,
    Settings,
    UserAccountModel,
    WhitelistIpModel,
    _ScalarList,
    _b64url_encode,
    _compute_totp_at,
    app_auth_router,
    app_main,
    build_totp_uri,
    create_bearer_token,
    datetime,
    decrypt_totp_secret,
    decrypt_totp_secret_with_rotation,
    encrypt_totp_secret,
    generate_totp_secret,
    hash_password,
    invalidate_rules_cache,
    json,
    os,
    patch,
    redis,
    rotate_all_totp_secrets,
    settings,
    tempfile,
    time,
    timezone,
    verify_totp_code,
)
import app.runtime as app_runtime  # noqa: E402


class AuthTotpRegressionTests(BaseSecurityTestCase):
    def test_stage4_dev_secrets_persistence_multiworker_consistency(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            secrets_file = os.path.join(tmpdir, "dev-secrets.json")
            with patch.dict(os.environ, {"SENTINEL_DEV_SECRETS_FILE": secrets_file}, clear=False):
                w1 = Settings(app_env="development")
                w2 = Settings(app_env="development")
                self.assertTrue(os.path.exists(secrets_file))
                mode = os.stat(secrets_file).st_mode & 0o777
                self.assertEqual(mode, 0o600)
                self.assertGreaterEqual(len(w1.soc_token_secret), 32)
                self.assertGreaterEqual(len(w1.fim_agent_token), 16)
                self.assertEqual(w1.soc_token_secret, w2.soc_token_secret)
                self.assertEqual(w1.fim_agent_token, w2.fim_agent_token)
                self.assertEqual(w1.totp_encryption_key, w2.totp_encryption_key)

                # Production still fails closed when secrets are empty (never reads dev-secrets)
                with self.assertRaises(ValueError):
                    Settings(
                        app_env="production",
                        soc_admin_password="SuperStrongPassword!2026",
                        database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
                        redis_url="redis://:realprodredis@redis:6379/0",
                    )


    async def test_phase7_rbac_lockout_totp_audit_fail_closed_and_headers(self):
        # 1. RBAC roles enforcement (viewer < analyst < admin)
        viewer_tok = create_bearer_token("alice", settings.soc_token_secret, role="viewer")
        analyst_tok = create_bearer_token("bob", settings.soc_token_secret, role="analyst")
        admin_tok = create_bearer_token("admin", settings.soc_token_secret, role="admin")

        rbac_users = {
            "alice": UserAccountModel(username="alice", role="viewer", salt_b64="s", password_hash_b64="h", token_version=1),
            "bob": UserAccountModel(username="bob", role="analyst", salt_b64="s", password_hash_b64="h", token_version=1),
        }
        rbac_db = MagicMock()
        rbac_db.get = AsyncMock(side_effect=lambda _model, key: rbac_users.get(key))

        with patch("app.deps.auth._is_token_revoked", AsyncMock(return_value=False)):
            v_claims = await app_main.require_viewer_auth(authorization=f"Bearer {viewer_tok}", x_service_token=None, db=rbac_db)
            self.assertEqual(v_claims["role"], "viewer")
            with self.assertRaises(HTTPException) as ctx_v:
                await app_main.require_analyst_auth(authorization=f"Bearer {viewer_tok}", x_service_token=None, db=rbac_db)
            self.assertEqual(ctx_v.exception.status_code, 403)

            a_claims = await app_main.require_analyst_auth(authorization=f"Bearer {analyst_tok}", x_service_token=None, db=rbac_db)
            self.assertEqual(a_claims["role"], "analyst")
            with self.assertRaises(HTTPException) as ctx_a:
                await app_main.require_admin_auth(authorization=f"Bearer {analyst_tok}", x_service_token=None, db=rbac_db)
            self.assertEqual(ctx_a.exception.status_code, 403)

            adm_claims = await app_main.require_admin_auth(authorization=f"Bearer {admin_tok}", x_service_token=None, db=rbac_db)
            self.assertEqual(adm_claims["role"], "admin")

            # Analyst cannot trigger block_ip on an event (403), but can acknowledge
            evt = AttackEventModel(event_code="EVT-RBAC1", source_ip="198.51.100.10", attack_type="SQLi", status="Logged")
            db_evt = MagicMock()
            db_evt.execute = AsyncMock(return_value=_ScalarList([evt]))
            db_evt.add = MagicMock()
            db_evt.commit = AsyncMock()
            with self.assertRaises(HTTPException) as ctx_blk:
                await app_main.update_event(
                    "EVT-RBAC1",
                    app_main.EventActionRequest(action="block_ip"),
                    request=None,
                    db=db_evt,
                    _admin=a_claims,
                )
            self.assertEqual(ctx_blk.exception.status_code, 403)
            ack_res = await app_main.update_event(
                "EVT-RBAC1",
                app_main.EventActionRequest(action="acknowledge"),
                request=None,
                db=db_evt,
                _admin=a_claims,
            )
            self.assertTrue(ack_res["ok"])
            self.assertEqual(ack_res["status"], "Acknowledged")

        # 2. TOTP 2FA setup/verify + login enforcement
        totp_secret = generate_totp_secret()
        uri = build_totp_uri(totp_secret, "analyst1")
        self.assertIn("otpauth://totp/", uri)
        fixed_ts = 1760000000
        code_ok = _compute_totp_at(totp_secret, fixed_ts // 30)
        self.assertTrue(verify_totp_code(totp_secret, code_ok, for_time=fixed_ts))
        self.assertFalse(verify_totp_code(totp_secret, "000000", window=0, for_time=fixed_ts))

        user_store: dict[str, UserAccountModel] = {}
        audit_rows: list[AuditLogModel] = []
        db_users = MagicMock()
        db_users.get = AsyncMock(side_effect=lambda model, key: user_store.get(key) if model is UserAccountModel else None)
        def _make_user_exec(store_ref):
            async def _exec(stmt):
                found = None
                for clause in getattr(stmt, "where_clauses", []) or []:
                    if isinstance(clause, tuple) and len(clause) == 2 and clause[0] == "eq":
                        found = store_ref.get(clause[1])
                        break
                res = MagicMock()
                res.scalar_one_or_none = lambda: found
                return res
            return _exec
        db_users.execute = AsyncMock(side_effect=_make_user_exec(user_store))
        db_users.add = lambda obj: (
            user_store.__setitem__(obj.username, obj)
            if isinstance(obj, UserAccountModel)
            else audit_rows.append(obj)
        )
        db_users.commit = AsyncMock()

        create_res = await app_main.create_user(
            app_main.UserCreateRequest(username="analyst1", password="StrongUser!2026", role="analyst"),
            request=None,
            db=db_users,
            _admin={"sub": "admin", "role": "admin"},
        )
        self.assertTrue(create_res["ok"])
        self.assertIn("analyst1", user_store)
        self.assertTrue(any(isinstance(a, AuditLogModel) and a.action == "user_create" for a in audit_rows))

        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_check_2fa_lockout", AsyncMock()),
            patch.object(app_auth_router, "_enforce_2fa_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_record_2fa_failure", AsyncMock(return_value=False)),
            patch.object(app_auth_router, "_clear_2fa_failures", AsyncMock()),
        ):
            setup_res = await app_main.setup_2fa(request=None, db=db_users, user={"sub": "analyst1", "role": "analyst"})
            # Dùng bước TOTP ngay trước (step - 1, hợp lệ trong window=1) để bước hiện tại dùng cho auth_login không trùng step (chống replay)
            live_code = _compute_totp_at(setup_res["secret"], (int(__import__("time").time()) // 30) - 1)
            verify_res = await app_main.verify_2fa(
                app_main.TotpVerifyRequest(code=live_code),
                request=None,
                db=db_users,
                user={"sub": "analyst1", "role": "analyst"},
            )
        self.assertTrue(verify_res["totp_enabled"])
        self.assertEqual(len(verify_res["recovery_codes"]), 8)
        self.assertNotEqual(user_store["analyst1"].totp_secret, setup_res["secret"])
        self.assertTrue(str(user_store["analyst1"].totp_secret).startswith("gAAAAA"))
        self.assertEqual(decrypt_totp_secret(user_store["analyst1"].totp_secret, settings.totp_encryption_key), setup_res["secret"])

        # Login with wrong TOTP -> 401; with valid TOTP -> 200 and analyst role token
        req_login = MagicMock()
        req_login.client = MagicMock(host="198.51.100.77")
        req_login.headers = {}
        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_username_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_check_account_lockout", AsyncMock()),
            patch.object(app_auth_router, "_record_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_record_username_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_mark_known_good_login_ip", AsyncMock()),
            patch.object(app_auth_router, "_clear_login_failures", AsyncMock()),
            patch.object(app_runtime.redis_client, "set", AsyncMock(return_value=True)),
            patch.object(app_runtime.redis_client, "getdel", AsyncMock(return_value=None)),
        ):
            with self.assertRaises(HTTPException) as ctx_2fa:
                await app_main.auth_login(
                    app_main.AuthCredentialsRequest(username="analyst1", password="StrongUser!2026", totp_code="999999"),
                    request=req_login,
                    db=db_users,
                )
            self.assertEqual(ctx_2fa.exception.status_code, 401)

            good_code = _compute_totp_at(setup_res["secret"], int(__import__("time").time()) // 30)
            login_ok = await app_main.auth_login(
                app_main.AuthCredentialsRequest(username="analyst1", password="StrongUser!2026", totp_code=good_code),
                request=req_login,
                db=db_users,
            )
            self.assertEqual(login_ok["role"], "analyst")
            self.assertEqual(login_ok["username"], "analyst1")

        # 3. Account lockout after threshold failures (fallback path)
        old_thresh = settings.account_lockout_threshold
        old_redis = app_runtime.redis_client
        try:
            settings.account_lockout_threshold = 2
            failing_redis = MagicMock()
            failing_redis.exists = AsyncMock(side_effect=redis.RedisError("down"))
            failing_redis.incr = AsyncMock(side_effect=redis.RedisError("down"))
            app_runtime.redis_client = failing_redis
            app_main.login_failures_fallback.clear()
            app_main.account_lockouts_fallback.clear()

            await app_main._record_login_failure("locked_user")
            await app_main._record_login_failure("locked_user")
            with self.assertRaises(HTTPException) as ctx_lock:
                await app_main._check_account_lockout("locked_user")
            self.assertEqual(ctx_lock.exception.status_code, 423)

            # 4. Fail-closed mode when Redis is down
            old_fc = settings.fail_closed_on_redis_error
            try:
                settings.fail_closed_on_redis_error = True
                with self.assertRaises(HTTPException) as ctx_fc:
                    await app_main._is_token_revoked("jti-xyz")
                self.assertEqual(ctx_fc.exception.status_code, 503)
            finally:
                settings.fail_closed_on_redis_error = old_fc
        finally:
            settings.account_lockout_threshold = old_thresh
            app_runtime.redis_client = old_redis
            app_main.login_failures_fallback.clear()
            app_main.account_lockouts_fallback.clear()

        # 5. Audit endpoint pagination + redaction (including None occurred_at resilience)
        audit_row = AuditLogModel(
            id=1,
            occurred_at=datetime.now(timezone.utc),
            actor="admin",
            actor_role="admin",
            action="firewall_block",
            target="198.51.100.55",
            ip_address="127.0.0.1",
            outcome="success",
            details_json='{"layer":"WAF Nginx"}',
        )
        audit_row_none = AuditLogModel(
            id=2,
            occurred_at=None,
            actor="admin",
            actor_role="admin",
            action="firewall_unblock",
            target="198.51.100.55",
            ip_address="127.0.0.1",
            outcome="success",
            details_json="{}",
        )
        db_audit = MagicMock()
        db_audit.execute = AsyncMock(side_effect=[_ScalarList([audit_row, audit_row_none]), _ScalarList([2])])
        audit_res = await app_main.list_audit_logs(limit=10, offset=0, db=db_audit, _admin={"sub": "admin", "role": "admin"})
        self.assertEqual(audit_res["total"], 2)
        self.assertEqual(audit_res["items"][0]["action"], "firewall_block")
        self.assertIsNotNone(audit_res["items"][0]["occurred_at"])
        self.assertIsNone(audit_res["items"][1]["occurred_at"])

        # 6. SecurityHeadersMiddleware attaches headers + no-store on /api/v1/auth/*
        sent_messages = []

        async def _dummy_app(_scope, _receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        mw = app_main.SecurityHeadersMiddleware(_dummy_app)

        async def _fake_send(msg):
            sent_messages.append(msg)

        async def _fake_recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        await mw({"type": "http", "path": "/api/v1/auth/login"}, _fake_recv, _fake_send)
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent_messages[0]["headers"]}
        self.assertEqual(hdrs["x-content-type-options"], "nosniff")
        self.assertEqual(hdrs["x-frame-options"], "DENY")
        self.assertEqual(hdrs["referrer-policy"], "no-referrer")
        self.assertEqual(hdrs["cache-control"], "no-store")


    async def test_stage5_totp_replay_recovery_reconfigure_enumeration_and_scoped_lockout(self):
        import hashlib as _hl
        import hmac as _hm

        # 1. create_bearer_token bắt buộc truyền role; token thiếu claim role phải bị 401
        with self.assertRaises(TypeError):
            create_bearer_token("alice", settings.soc_token_secret)  # type: ignore[call-arg]

        no_role_payload = _b64url_encode(
            json.dumps({"sub": "alice", "iat": int(time.time()), "exp": int(time.time()) + 300, "jti": "nr1"}).encode("utf-8")
        )
        sig = _b64url_encode(_hm.new(settings.soc_token_secret.encode("utf-8"), no_role_payload.encode("ascii"), _hl.sha256).digest())
        no_role_db = MagicMock()
        no_role_db.get = AsyncMock(return_value=None)
        with patch("app.deps.auth._is_token_revoked", AsyncMock(return_value=False)):
            with self.assertRaises(HTTPException) as ctx_norole:
                await app_main.require_viewer_auth(authorization=f"Bearer {no_role_payload}.{sig}", x_service_token=None, db=no_role_db)
            self.assertEqual(ctx_norole.exception.status_code, 401)

        # 2. TOTP setup/verify, replay protection, recovery code single-use & re-setup guard
        user_store: dict[str, UserAccountModel] = {}
        audit_rows: list[AuditLogModel] = []
        db_u = MagicMock()
        db_u.get = AsyncMock(side_effect=lambda model, key: user_store.get(key) if model is UserAccountModel else None)
        async def _exec_u(stmt):
            found = None
            for clause in getattr(stmt, "where_clauses", []) or []:
                if isinstance(clause, tuple) and len(clause) == 2 and clause[0] == "eq":
                    found = user_store.get(clause[1])
                    break
            res = MagicMock()
            res.scalar_one_or_none = lambda: found
            return res
        db_u.execute = AsyncMock(side_effect=_exec_u)
        db_u.add = lambda obj: (
            user_store.__setitem__(obj.username, obj) if isinstance(obj, UserAccountModel) else audit_rows.append(obj)
        )
        db_u.commit = AsyncMock()

        await app_main.create_user(
            app_main.UserCreateRequest(username="secops1", password="StrongUser!2026", role="analyst"),
            request=None,
            db=db_u,
            _admin={"sub": "admin", "role": "admin"},
        )
        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_check_2fa_lockout", AsyncMock()),
            patch.object(app_auth_router, "_enforce_2fa_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_record_2fa_failure", AsyncMock(return_value=False)),
            patch.object(app_auth_router, "_clear_2fa_failures", AsyncMock()),
        ):
            setup1 = await app_main.setup_2fa(request=None, db=db_u, user={"sub": "secops1", "role": "analyst"})
            step_now = int(time.time()) // 30
            code_t0 = _compute_totp_at(setup1["secret"], step_now - 1)
            verify1 = await app_main.verify_2fa(
                app_main.TotpVerifyRequest(code=code_t0),
                request=None,
                db=db_u,
                user={"sub": "secops1", "role": "analyst"},
            )
        self.assertEqual(len(verify1["recovery_codes"]), 8)

        req_login = MagicMock()
        req_login.client = MagicMock(host="198.51.100.44")
        req_login.headers = {}
        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_username_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_check_account_lockout", AsyncMock()),
            patch.object(app_auth_router, "_record_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_record_username_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_mark_known_good_login_ip", AsyncMock()),
            patch.object(app_auth_router, "_clear_login_failures", AsyncMock()),
            patch.object(app_auth_router, "_check_2fa_lockout", AsyncMock()),
            patch.object(app_auth_router, "_enforce_2fa_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_record_2fa_failure", AsyncMock(return_value=False)),
            patch.object(app_auth_router, "_clear_2fa_failures", AsyncMock()),
            patch.object(app_runtime.redis_client, "set", AsyncMock(return_value=True)),
            patch.object(app_runtime.redis_client, "getdel", AsyncMock(return_value=None)),
        ):
            # Replay cùng mã code_t0 trong cùng bước TOTP -> bị từ chối 401
            with self.assertRaises(HTTPException) as ctx_replay:
                await app_main.auth_login(
                    app_main.AuthCredentialsRequest(username="secops1", password="StrongUser!2026", totp_code=code_t0),
                    request=req_login,
                    db=db_u,
                )
            self.assertEqual(ctx_replay.exception.status_code, 401)

            # Re-setup khi đã bật 2FA nhưng thiếu mã TOTP hiện tại -> 401, không ghi đè totp_secret cũ
            old_cipher = user_store["secops1"].totp_secret
            with self.assertRaises(HTTPException) as ctx_resetup:
                await app_main.setup_2fa(request=None, db=db_u, user={"sub": "secops1", "role": "analyst"})
            self.assertEqual(ctx_resetup.exception.status_code, 401)
            self.assertEqual(user_store["secops1"].totp_secret, old_cipher)

            # Dùng recovery code hợp lệ đăng nhập lần 1 -> thành công và tiêu thụ; lần 2 -> 401
            rec_code = verify1["recovery_codes"][0]
            login_rec = await app_main.auth_login(
                app_main.AuthCredentialsRequest(username="secops1", password="StrongUser!2026", totp_code=rec_code),
                request=req_login,
                db=db_u,
            )
            self.assertEqual(login_rec["role"], "analyst")
            with self.assertRaises(HTTPException) as ctx_rec_reuse:
                await app_main.auth_login(
                    app_main.AuthCredentialsRequest(username="secops1", password="StrongUser!2026", totp_code=rec_code),
                    request=req_login,
                    db=db_u,
                )
            self.assertEqual(ctx_rec_reuse.exception.status_code, 401)

            # User không tồn tại -> thông báo đồng nhất + audit actor_role='unknown' + vẫn chạy dummy scrypt
            with self.assertRaises(HTTPException) as ctx_nouser:
                await app_main.auth_login(
                    app_main.AuthCredentialsRequest(username="ghost_user", password="WrongPassword!2026"),
                    request=req_login,
                    db=db_u,
                )
            self.assertEqual(ctx_nouser.exception.status_code, 401)
            self.assertEqual(ctx_nouser.exception.detail, app_main.UNIFORM_AUTH_ERROR)
            self.assertEqual(audit_rows[-1].actor_role, "unknown")

        # 3. IP-scoped lockout (chỉ khóa IP tấn công, không DoS toàn cục) + global cap >= 50/h
        old_thresh = settings.account_lockout_threshold
        old_r = app_runtime.redis_client
        try:
            settings.account_lockout_threshold = 2
            failing_r = MagicMock()
            failing_r.exists = AsyncMock(side_effect=redis.RedisError("down"))
            failing_r.incr = AsyncMock(side_effect=redis.RedisError("down"))
            app_runtime.redis_client = failing_r
            app_main.login_failures_fallback.clear()
            app_main.account_lockouts_fallback.clear()
            app_main.account_strikes_fallback.clear()

            await app_main._record_login_failure("admin", "198.51.100.200")
            await app_main._record_login_failure("admin", "198.51.100.200")
            with self.assertRaises(HTTPException) as ctx_ip_lock:
                await app_main._check_account_lockout("admin", "198.51.100.200")
            self.assertEqual(ctx_ip_lock.exception.status_code, 423)

            # IP hợp lệ khác không bị ảnh hưởng bởi lockout của IP tấn công
            await app_main._check_account_lockout("admin", "203.0.113.10")

            # Vượt ngưỡng global 50 lần/giờ trên nhiều IP -> kích hoạt khóa toàn cục cho tài khoản
            for idx in range(app_main.GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD):
                await app_main._record_login_failure("victim_global", f"198.51.100.{idx % 200 + 1}")
            with self.assertRaises(HTTPException) as ctx_global:
                await app_main._check_account_lockout("victim_global", "203.0.113.10")
            self.assertEqual(ctx_global.exception.status_code, 423)
        finally:
            settings.account_lockout_threshold = old_thresh
            app_runtime.redis_client = old_r
            app_main.login_failures_fallback.clear()
            app_main.account_lockouts_fallback.clear()
            app_main.account_strikes_fallback.clear()


    async def test_stage5_totp_rotation_whitelist_sync_login_scan_and_sec_event_throttle(self):
        from cryptography.fernet import Fernet as _Fernet

        # 1. TOTP Key Rotation: config validation + decrypt_totp_secret_with_rotation + auto re-encrypt on login + CLI tool
        with self.assertRaises(ValueError):
            Settings(app_env="development", totp_encryption_keys_previous="not-a-valid-key")

        key_v1 = _Fernet.generate_key().decode("ascii")
        key_v2 = _Fernet.generate_key().decode("ascii")
        secret_a = generate_totp_secret()
        cipher_v1 = encrypt_totp_secret(secret_a, key_v1)

        plain, needs_re = decrypt_totp_secret_with_rotation(cipher_v1, key_v2, [key_v1])
        self.assertEqual(plain, secret_a)
        self.assertTrue(needs_re)

        cipher_v2 = encrypt_totp_secret(secret_a, key_v2)
        plain2, needs_re2 = decrypt_totp_secret_with_rotation(cipher_v2, key_v2, [key_v1])
        self.assertEqual(plain2, secret_a)
        self.assertFalse(needs_re2)

        # Verify offline CLI rotate_all_totp_secrets dry-run & real run
        salt_b64, hash_b64 = hash_password("StrongUser!2026")
        u1 = UserAccountModel(
            username="rot_user1",
            role="analyst",
            salt_b64=salt_b64,
            password_hash_b64=hash_b64,
            totp_secret=cipher_v1,
            totp_enabled=True,
        )
        u2 = UserAccountModel(
            username="rot_user2",
            role="viewer",
            salt_b64=salt_b64,
            password_hash_b64=hash_b64,
            totp_secret=cipher_v2,
            totp_enabled=True,
        )
        db_rot = MagicMock()
        db_rot.execute = AsyncMock(return_value=_ScalarList([u1, u2]))
        db_rot.commit = AsyncMock()
        dry_summary = await rotate_all_totp_secrets(db_rot, key_v2, [key_v1], dry_run=True)
        self.assertEqual(dry_summary["rotated"], 1)
        self.assertEqual(dry_summary["already_current"], 1)
        self.assertEqual(dry_summary["failed"], 0)
        self.assertEqual(u1.totp_secret, cipher_v1)
        db_rot.commit.assert_not_awaited()

        real_summary = await rotate_all_totp_secrets(db_rot, key_v2, [key_v1], dry_run=False)
        self.assertEqual(real_summary["rotated"], 1)
        db_rot.commit.assert_awaited_once()
        # u1.totp_secret now decryptable solely with key_v2 (no previous_keys needed)
        self.assertEqual(decrypt_totp_secret_with_rotation(u1.totp_secret, key_v2)[0], secret_a)

        # Verify auto-reencrypt on auth_login when user holds v1 ciphertext
        old_key = settings.totp_encryption_key
        old_prev_keys = settings.totp_encryption_keys_previous
        try:
            u_login = UserAccountModel(
                username="rot_login",
                role="analyst",
                salt_b64=salt_b64,
                password_hash_b64=hash_b64,
                totp_secret=cipher_v1,
                totp_enabled=True,
                last_used_totp_step=0,
            )
            db_l = MagicMock()
            db_l.get = AsyncMock(return_value=u_login)
            _res_l = MagicMock()
            _res_l.scalar_one_or_none = lambda: u_login
            db_l.execute = AsyncMock(return_value=_res_l)
            db_l.add = MagicMock()
            db_l.commit = AsyncMock()
            settings.totp_encryption_key = key_v2
            settings.totp_encryption_keys_previous = [key_v1]
            req_l = MagicMock()
            req_l.client = MagicMock(host="198.51.100.33")
            req_l.headers = {}
            good_totp = _compute_totp_at(secret_a, int(time.time()) // 30)
            with (
                patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
                patch.object(app_auth_router, "_enforce_auth_rate_limit", AsyncMock()),
                patch.object(app_auth_router, "_enforce_auth_username_rate_limit", AsyncMock()),
                patch.object(app_auth_router, "_check_account_lockout", AsyncMock()),
                patch.object(app_auth_router, "_mark_known_good_login_ip", AsyncMock()),
                patch.object(app_auth_router, "_clear_login_failures", AsyncMock()),
            ):
                login_res = await app_main.auth_login(
                    app_main.AuthCredentialsRequest(username="rot_login", password="StrongUser!2026", totp_code=good_totp),
                    request=req_l,
                    db=db_l,
                )
            self.assertTrue(login_res["ok"])
            self.assertNotEqual(u_login.totp_secret, cipher_v1)
            self.assertEqual(decrypt_totp_secret_with_rotation(u_login.totp_secret, key_v2)[0], secret_a)
        finally:
            settings.totp_encryption_key = old_key
            settings.totp_encryption_keys_previous = old_prev_keys

        # 2. Whitelist reload sync_whitelist_cache clears negative cache sentinel:wl_neg:*
        wl_set: set[str] = set()
        wl_neg_keys = {"sentinel:wl_neg:203.0.113.77": "1"}
        r_sync = MagicMock()
        r_sync.sadd = AsyncMock(side_effect=lambda _k, ip: wl_set.add(ip))
        r_sync.delete = AsyncMock(side_effect=lambda k: wl_neg_keys.pop(k, None))
        db_wl = MagicMock()
        db_wl.execute = AsyncMock(return_value=_ScalarList([WhitelistIpModel(ip="203.0.113.77", label="SOC")]))
        synced_count = await FirewallEnforcer(r_sync).sync_whitelist_cache(db_wl)
        self.assertEqual(synced_count, 1)
        self.assertIn("203.0.113.77", wl_set)
        self.assertNotIn("sentinel:wl_neg:203.0.113.77", wl_neg_keys)

        # 3. /api/v1/auth/login scans username/totp_code for SQLi without logging raw password
        login_attack_body = json.dumps({"username": "admin'--", "password": "MyUltraSecretLoginPassword!99"}).encode("utf-8")
        db_mw = MagicMock()
        added_mw_events: list[AttackEventModel] = []
        db_mw.add = lambda obj: added_mw_events.append(obj)
        db_mw.commit = AsyncMock()
        db_mw.get = AsyncMock(return_value=None)

        class DummyRuleRedis:
            async def exists(self, _k):
                return 0

            async def sismember(self, _k, _v):
                return False

            async def setex(self, *_a):
                return True

            def pipeline(self):
                p = MagicMock()
                p.zremrangebyscore = MagicMock()
                p.zadd = MagicMock()
                p.zcard = MagicMock()
                p.expire = MagicMock()
                p.execute = AsyncMock(return_value=[0, 1, 1, True])
                return p

            async def publish(self, *_a):
                return 1

        sqli_rule = DetectionRuleModel(
            id="RULE-SQLI-01",
            name="SQLi",
            attack_type="SQLi",
            mechanism="Regex",
            threshold_value=1,
            window_seconds=1,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
        )
        mw_exec_calls = 0

        async def _fake_mw_execute(_stmt):
            nonlocal mw_exec_calls
            mw_exec_calls += 1
            if mw_exec_calls == 1:
                return _ScalarList([sqli_rule])
            return _ScalarList([])

        db_mw.execute = AsyncMock(side_effect=_fake_mw_execute)
        invalidate_rules_cache()
        sent_msgs: list[dict] = []

        async def _recv_login():
            return {"type": "http.request", "body": login_attack_body, "more_body": False}

        async def _send_login(msg):
            sent_msgs.append(msg)

        app_called = False

        async def _downstream(_scope, _r, _s):
            nonlocal app_called
            app_called = True

        old_bl_path = settings.nginx_blocklist_path
        with tempfile.TemporaryDirectory() as bl_tmpdir:
            settings.nginx_blocklist_path = os.path.join(bl_tmpdir, "blocked_ips.conf")
            try:
                with patch("app.middleware.http_collector.AsyncSessionLocal", return_value=MagicMock(__aenter__=AsyncMock(return_value=db_mw), __aexit__=AsyncMock(return_value=False))):
                    mw = HttpSecurityCollectorMiddleware(_downstream, redis_client=DummyRuleRedis())
                    await mw(
                        {
                            "type": "http",
                            "method": "POST",
                            "path": "/api/v1/auth/login",
                            "query_string": b"",
                            "headers": [],
                            "client": ("198.51.100.90", 50000),
                            "scheme": "https",
                        },
                        _recv_login,
                        _send_login,
                    )
            finally:
                settings.nginx_blocklist_path = old_bl_path

        self.assertFalse(app_called)
        self.assertEqual(sent_msgs[0]["status"], 403)
        self.assertTrue(any(isinstance(e, AttackEventModel) and e.attack_type == "SQLi" for e in added_mw_events))
        logged_blob = json.dumps([e.payload for e in added_mw_events if isinstance(e, AttackEventModel)])
        self.assertIn("admin'--", logged_blob)
        self.assertNotIn("MyUltraSecretLoginPassword!99", logged_blob)

        # 4. _record_throttled_security_event writes only once within 30s throttle window
        app_main._SECURITY_EVENT_THROTTLE.clear()
        sec_added: list[AttackEventModel] = []
        db_sec = MagicMock()
        db_sec.add = lambda obj: sec_added.append(obj)
        db_sec.commit = AsyncMock()
        with patch("app.runtime.AsyncSessionLocal", return_value=MagicMock(__aenter__=AsyncMock(return_value=db_sec), __aexit__=AsyncMock(return_value=False))):
            for _ in range(5):
                await app_main._record_throttled_security_event(
                    attack_type="BFF-SIGNATURE-FAIL",
                    rule_id="BFF-SIGNATURE-FAIL",
                    rule_name="Chữ ký BFF lỗi",
                    source_ip="172.28.0.14",
                    method="POST",
                    endpoint="/api/v1/rules/RULE-1",
                    matched_pattern="invalid_or_expired_signature",
                )
        self.assertEqual(len(sec_added), 1)
        app_main._SECURITY_EVENT_THROTTLE.clear()

    async def test_item3_non_ascii_compare_digest_and_totp_returns_401(self) -> None:
        """Item 3: non-ASCII X-FIM-Token and Unicode-digit TOTP codes must return 401 (never TypeError/500)."""
        from app.core.security import verify_totp_code_with_step
        from app.deps.auth import require_fim_or_admin_auth

        db_mock = MagicMock()
        db_mock.get = AsyncMock(return_value=None)

        # 1. Non-ASCII X-FIM-Token ("é") -> HTTP 401, not TypeError
        old_fim_token = settings.fim_agent_token
        try:
            settings.fim_agent_token = "ascii-fim-agent-secret-token-2026"
            with self.assertRaises(HTTPException) as ctx_non_ascii:
                await require_fim_or_admin_auth(
                    request=None,
                    x_fim_token="tôken-é-non-ascii",
                    authorization=None,
                    db=db_mock,
                )
            self.assertEqual(ctx_non_ascii.exception.status_code, 401)

            # 2. Empty configured fim_agent_token must always reject even empty header
            settings.fim_agent_token = ""
            with self.assertRaises(HTTPException) as ctx_empty_cfg:
                await require_fim_or_admin_auth(
                    request=None,
                    x_fim_token="",
                    authorization=None,
                    db=db_mock,
                )
            self.assertEqual(ctx_empty_cfg.exception.status_code, 401)
        finally:
            settings.fim_agent_token = old_fim_token

        # 3. Direct verify_totp_code_with_step with Unicode digits -> (False, None)
        totp_secret = generate_totp_secret()
        for bad_unicode_code in ("²²²²²²", "٣٣٣٣٣٣", "１２３４５６"):
            self.assertTrue(bad_unicode_code.isdigit())
            ok, step = verify_totp_code_with_step(totp_secret, bad_unicode_code)
            self.assertFalse(ok)
            self.assertIsNone(step)
            with self.assertRaises(ValueError):
                app_main.TotpVerifyRequest(code=bad_unicode_code)

        # 4. auth_login with Unicode-digit totp_code -> HTTP 401 (never 500)
        salt_b64, hash_b64 = hash_password("StrongUser!2026")
        user_obj = UserAccountModel(
            username="unicode_totp_user",
            password_hash_b64=hash_b64,
            salt_b64=salt_b64,
            role="analyst",
            totp_enabled=True,
            totp_secret=encrypt_totp_secret(totp_secret, settings.totp_encryption_key),
            recovery_codes_json="[]",
            last_used_totp_step=0,
            token_version=1,
        )
        db_u = MagicMock()
        db_u.get = AsyncMock(side_effect=lambda model, key: user_obj if model is UserAccountModel and key == "unicode_totp_user" else None)
        _res_u = MagicMock()
        _res_u.scalar_one_or_none = lambda: user_obj
        db_u.execute = AsyncMock(return_value=_res_u)
        db_u.add = MagicMock()
        db_u.commit = AsyncMock()
        req_login = MagicMock()
        req_login.client = MagicMock(host="198.51.100.88")
        req_login.headers = {}

        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_username_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_check_account_lockout", AsyncMock()),
            patch.object(app_auth_router, "_record_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_record_username_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_write_throttled_login_failure_audit", AsyncMock()),
        ):
            for bad_code in ("²²²²²²", "٣٣٣٣٣٣"):
                with self.assertRaises(HTTPException) as ctx_login:
                    await app_main.auth_login(
                        app_main.AuthCredentialsRequest(
                            username="unicode_totp_user",
                            password="StrongUser!2026",
                            totp_code=bad_code,
                        ),
                        request=req_login,
                        db=db_u,
                    )
                self.assertEqual(ctx_login.exception.status_code, 401)

    async def test_item4_concurrent_totp_and_recovery_login_single_winner(self) -> None:
        """Item 4: auth_login uses SELECT ... FOR UPDATE and commits before issuing token so concurrent reuse yields strictly 1 winner."""
        import asyncio
        from app.core.security import generate_recovery_codes

        totp_secret = generate_totp_secret()
        plain_recovery_codes, recovery_json = generate_recovery_codes(count=4)
        salt_b64, hash_b64 = hash_password("ConcurrentPass!2026")
        persisted = {
            "username": "race_user",
            "password_hash_b64": hash_b64,
            "salt_b64": salt_b64,
            "role": "analyst",
            "totp_enabled": True,
            "totp_secret": encrypt_totp_secret(totp_secret, settings.totp_encryption_key),
            "recovery_codes_json": recovery_json,
            "last_used_totp_step": 0,
            "token_version": 1,
        }
        row_lock = asyncio.Lock()
        seen_for_update: list[bool] = []
        commit_events: list[str] = []

        class _RowLockingSession:
            def __init__(self):
                self._loaded: UserAccountModel | None = None
                self._holds_lock = False

            async def execute(self, stmt):
                is_for_update = bool(getattr(stmt, "for_update", False))
                seen_for_update.append(is_for_update)
                if is_for_update:
                    await row_lock.acquire()
                    self._holds_lock = True
                # Yield to event loop so concurrent callers overlap if not serialized by FOR UPDATE
                await asyncio.sleep(0.02)
                self._loaded = UserAccountModel(**persisted)
                res = MagicMock()
                res.scalar_one_or_none = lambda: self._loaded
                return res

            def add(self, _obj):
                return None

            async def commit(self):
                if self._loaded is not None:
                    persisted["last_used_totp_step"] = self._loaded.last_used_totp_step
                    persisted["recovery_codes_json"] = self._loaded.recovery_codes_json
                    persisted["totp_secret"] = self._loaded.totp_secret
                commit_events.append("commit")
                if self._holds_lock:
                    self._holds_lock = False
                    row_lock.release()

            async def rollback(self):
                if self._holds_lock:
                    self._holds_lock = False
                    row_lock.release()

        req = MagicMock()
        req.client = MagicMock(host="198.51.100.91")
        req.headers = {}

        async def _attempt(code: str):
            sess = _RowLockingSession()
            try:
                return await app_main.auth_login(
                    app_main.AuthCredentialsRequest(
                        username="race_user",
                        password="ConcurrentPass!2026",
                        totp_code=code,
                    ),
                    request=req,
                    db=sess,
                )
            except HTTPException as exc:
                await sess.rollback()
                return exc.status_code

        live_totp = _compute_totp_at(totp_secret, int(time.time()) // 30)
        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_enforce_auth_username_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_check_account_lockout", AsyncMock()),
            patch.object(app_auth_router, "_record_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_record_username_login_failure", AsyncMock()),
            patch.object(app_auth_router, "_write_throttled_login_failure_audit", AsyncMock()),
            patch.object(app_auth_router, "_clear_login_failures", AsyncMock()),
            patch.object(app_auth_router, "_mark_known_good_login_ip", AsyncMock()),
        ):
            r1, r2 = await asyncio.gather(_attempt(live_totp), _attempt(live_totp))
            self.assertTrue(all(seen_for_update) and len(seen_for_update) == 2)
            successes = [r for r in (r1, r2) if isinstance(r, dict) and r.get("ok")]
            failures = [r for r in (r1, r2) if r == 401]
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(failures), 1)
            self.assertGreaterEqual(len(commit_events), 1)

            # Same guarantee for concurrent recovery code reuse
            rec_code = plain_recovery_codes[0]
            rr1, rr2 = await asyncio.gather(_attempt(rec_code), _attempt(rec_code))
            rec_successes = [r for r in (rr1, rr2) if isinstance(r, dict) and r.get("ok")]
            rec_failures = [r for r in (rr1, rr2) if r == 401]
            self.assertEqual(len(rec_successes), 1)
            self.assertEqual(len(rec_failures), 1)

    def test_item8_username_re_forbids_dot_only_usernames(self):
        """Item 8: USERNAME_RE forbids '.', '..', '...', etc. while allowing valid dotted usernames."""
        from app.core.security import sign_bff_request, verify_bff_request_signature
        from app.deps.state import AuthCredentialsRequest, UserCreateRequest

        for bad_user in ("..", "...", "...."):
            with self.assertRaises(ValueError, msg=f"AuthCredentialsRequest must reject {bad_user!r}"):
                AuthCredentialsRequest(username=bad_user, password="ValidPassword!2026")
            with self.assertRaises(ValueError, msg=f"UserCreateRequest must reject {bad_user!r}"):
                UserCreateRequest(username=bad_user, password="ValidPassword!2026", role="analyst")

        # Valid usernames with dots still accepted
        ok_cred = AuthCredentialsRequest(username="alice.soc", password="ValidPassword!2026")
        ok_create = UserCreateRequest(username="bob.ops-1", password="ValidPassword!2026", role="viewer")
        self.assertEqual(ok_cred.username, "alice.soc")
        self.assertEqual(ok_create.username, "bob.ops-1")

        # verify_bff_request_signature also rejects dot-only acting_user
        import hashlib as _hashlib

        secret = "bff-item8-secret-1234567890"
        empty_sha = _hashlib.sha256(b"").hexdigest()
        nonce_hex = "0123456789abcdef0123456789abcdef"
        sig = sign_bff_request(
            service_token=secret,
            method="GET",
            path_with_query="/api/v1/snapshot",
            body_sha256_hex=empty_sha,
            timestamp=1700000000,
            nonce=nonce_hex,
            acting_user="..",
            acting_role="viewer",
            key_id="current",
            acting_ver=1,
        )
        self.assertIsNone(
            verify_bff_request_signature(
                service_token=secret,
                method="GET",
                path="/api/v1/snapshot",
                query_string="",
                body_sha256_hex=empty_sha,
                key_id="current",
                timestamp_raw="1700000000",
                nonce=nonce_hex,
                acting_user="..",
                acting_role="viewer",
                acting_ver="1",
                signature=sig,
                now_ts=1700000000,
            )
        )

    async def test_item6_create_user_rejects_internal_identities_and_2fa_uses_for_update(self) -> None:
        """Item 6: create_user rejects reserved internal service identities (400) and setup_2fa/verify_2fa lock rows with FOR UPDATE."""
        import asyncio

        user_store: dict[str, UserAccountModel] = {}
        db_create = MagicMock()
        db_create.get = AsyncMock(side_effect=lambda model, key: user_store.get(key) if model is UserAccountModel else None)
        db_create.add = lambda obj: user_store.__setitem__(obj.username, obj) if isinstance(obj, UserAccountModel) else None
        db_create.commit = AsyncMock()

        for reserved in ("system", "service", "express-ws-bridge", "SYSTEM", "Service"):
            with self.assertRaises(HTTPException, msg=f"create_user must reject {reserved!r}") as ctx:
                await app_main.create_user(
                    app_main.UserCreateRequest(username=reserved, password="StrongUser!2026", role="viewer"),
                    request=None,
                    db=db_create,
                    _admin={"sub": "admin", "role": "admin"},
                )
            self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(user_store, {})

        # Verify setup_2fa and verify_2fa query UserAccountModel with FOR UPDATE and serialize concurrent verify_2fa
        salt_b64, hash_b64 = hash_password("TwoFactorRace!2026")
        persisted: dict[str, object] = {
            "username": "tfa_race",
            "password_hash_b64": hash_b64,
            "salt_b64": salt_b64,
            "role": "analyst",
            "totp_enabled": False,
            "totp_secret": None,
            "pending_totp_secret": None,
            "recovery_codes_json": "[]",
            "last_used_totp_step": 0,
            "token_version": 1,
        }
        row_lock = asyncio.Lock()
        seen_for_update: list[bool] = []

        class _RowLocking2FASession:
            def __init__(self):
                self._loaded: UserAccountModel | None = None
                self._holds_lock = False

            async def execute(self, stmt):
                is_for_update = bool(getattr(stmt, "for_update", False))
                seen_for_update.append(is_for_update)
                if is_for_update:
                    await row_lock.acquire()
                    self._holds_lock = True
                await asyncio.sleep(0.02)
                self._loaded = UserAccountModel(**persisted)
                res = MagicMock()
                res.scalar_one_or_none = lambda: self._loaded
                return res

            def add(self, _obj):
                return None

            async def commit(self):
                if self._loaded is not None:
                    persisted["totp_enabled"] = self._loaded.totp_enabled
                    persisted["totp_secret"] = self._loaded.totp_secret
                    persisted["pending_totp_secret"] = self._loaded.pending_totp_secret
                    persisted["last_used_totp_step"] = self._loaded.last_used_totp_step
                    persisted["recovery_codes_json"] = self._loaded.recovery_codes_json
                    persisted["token_version"] = self._loaded.token_version
                if self._holds_lock:
                    self._holds_lock = False
                    row_lock.release()

            async def rollback(self):
                if self._holds_lock:
                    self._holds_lock = False
                    row_lock.release()

        with (
            patch.object(app_auth_router, "_reject_if_ip_blocked", AsyncMock()),
            patch.object(app_auth_router, "_check_2fa_lockout", AsyncMock()),
            patch.object(app_auth_router, "_enforce_2fa_rate_limit", AsyncMock()),
            patch.object(app_auth_router, "_record_2fa_failure", AsyncMock(return_value=False)),
            patch.object(app_auth_router, "_clear_2fa_failures", AsyncMock()),
            patch.object(app_auth_router, "_clear_known_good_login_ips", AsyncMock()),
        ):
            setup_sess = _RowLocking2FASession()
            setup_res = await app_main.setup_2fa(
                request=None,
                db=setup_sess,
                user={"sub": "tfa_race", "role": "analyst"},
            )
            self.assertTrue(setup_res["ok"])
            self.assertEqual(seen_for_update, [True])

            live_code = _compute_totp_at(setup_res["secret"], int(time.time()) // 30)

            async def _attempt_verify():
                sess = _RowLocking2FASession()
                try:
                    return await app_main.verify_2fa(
                        app_main.TotpVerifyRequest(code=live_code),
                        request=None,
                        db=sess,
                        user={"sub": "tfa_race", "role": "analyst"},
                    )
                except HTTPException as exc:
                    await sess.rollback()
                    return exc.status_code

            v1, v2 = await asyncio.gather(_attempt_verify(), _attempt_verify())
            self.assertEqual(seen_for_update, [True, True, True])
            successes = [r for r in (v1, v2) if isinstance(r, dict) and r.get("ok")]
            failures = [r for r in (v1, v2) if r == 401]
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(failures), 1)


if __name__ == "__main__":
    unittest.main()
