"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    BaseSecurityTestCase,
    HTTPException,
    Header,
    MagicMock,
    app_deps,
    app_main,
    canonicalize_request_target,
    derive_bff_hmac_key,
    patch,
    redis,
    settings,
    sign_bff_request,
    time,
    types,
    verify_bff_request_signature,
)
import app.runtime as app_runtime  # noqa: E402


class _FakeUserDB:
    def __init__(self, users: dict | None = None):
        self.users = dict(users or {})

    async def get(self, model, key):
        return self.users.get(key)


class BffSigningRegressionTests(BaseSecurityTestCase):
    async def test_phase6_bff_service_token_auth(self):
        import hashlib as _hl

        old_svc = settings.bff_service_token
        old_prev = settings.bff_service_token_previous
        old_kid = settings.bff_key_id
        old_prev_kid = settings.bff_previous_key_id
        old_redis = app_runtime.redis_client

        class NonceRedis:
            def __init__(self):
                self.nonces: set[str] = set()

            async def set(self, key, _val, nx=False, ex=None):
                if nx and key in self.nonces:
                    return False
                self.nonces.add(key)
                return True

        def make_req(method: str, path: str, query: str = "", raw_body: bytes = b""):
            req = MagicMock()
            req.method = method
            req.url = types.SimpleNamespace(path=path, query=query)
            req.client = types.SimpleNamespace(host="172.28.0.14")
            req.state = types.SimpleNamespace(raw_body_sha256=_hl.sha256(raw_body).hexdigest())
            req.body = AsyncMock(return_value=raw_body)
            return req

        user_db = _FakeUserDB(
            {
                "analyst1": types.SimpleNamespace(username="analyst1", role="analyst", token_version=1),
            }
        )

        def call_dep(
            dep_fn,
            req,
            *,
            key_id=None,
            ts=None,
            nonce=None,
            sig=None,
            user=None,
            role=None,
            ver="1",
            legacy_tok=None,
            db=user_db,
        ):
            return dep_fn(
                request=req,
                authorization=None,
                x_service_token=legacy_tok,
                x_bff_key_id=key_id,
                x_bff_timestamp=str(ts) if ts is not None else None,
                x_bff_nonce=nonce,
                x_bff_signature=sig,
                x_acting_user=user,
                x_acting_role=role,
                x_acting_ver=str(ver) if ver is not None else None,
                db=db,
            )

        svc = "svc-secret-token-2026-xyz"
        prev_svc = "svc-prev-rotated-token-2025-abc"
        nonce_redis = NonceRedis()
        recorded_sec_events: list[dict] = []

        async def _capture_sec_event(**kwargs):
            recorded_sec_events.append(kwargs)

        try:
            settings.bff_service_token = svc
            settings.bff_service_token_previous = prev_svc
            settings.bff_key_id = "current"
            settings.bff_previous_key_id = "previous"
            app_runtime.redis_client = nonce_redis

            # HKDF output is distinct from raw token and matches canonicalize_request_target
            self.assertEqual(len(derive_bff_hmac_key(svc)), 32)
            self.assertNotEqual(derive_bff_hmac_key(svc), svc.encode("utf-8"))
            self.assertEqual(canonicalize_request_target("/api/v1/events/?b=2&a=1"), "/api/v1/events?a=1&b=2")

            with patch.object(app_deps.security_events, "_record_throttled_security_event", _capture_sec_event):
                ts = int(time.time())
                body_bytes = b'{"action":"block_ip","ttl":60}'
                body_hash = _hl.sha256(body_bytes).hexdigest()
                req_admin = make_req("POST", "/api/v1/firewall/block", "layer=waf", body_bytes)

                n1 = "a" * 32
                admin_sig = sign_bff_request(svc, "POST", "/api/v1/firewall/block?layer=waf", body_hash, ts, n1, "soc-admin", "admin", "current", 1)
                claims = await call_dep(
                    app_main.require_admin_auth,
                    req_admin,
                    key_id="current",
                    ts=ts,
                    nonce=n1,
                    sig=admin_sig,
                    user="soc-admin",
                    role="admin",
                    ver="1",
                )
                self.assertEqual(claims["sub"], "soc-admin")
                self.assertEqual(claims["role"], "admin")
                self.assertEqual(claims["ver"], 1)
                self.assertEqual(claims["via"], "express-bff")
                self.assertEqual(claims["key_id"], "current")
                self.assertTrue(claims["service"])

                # Replay cùng nonce -> bị từ chối 401 + ghi sự kiện BFF-SIGNATURE-FAIL
                with self.assertRaises(HTTPException) as ctx_replay:
                    await call_dep(
                        app_main.require_admin_auth,
                        req_admin,
                        key_id="current",
                        ts=ts,
                        nonce=n1,
                        sig=admin_sig,
                        user="soc-admin",
                        role="admin",
                        ver="1",
                    )
                self.assertEqual(ctx_replay.exception.status_code, 401)
                self.assertEqual(recorded_sec_events[-1]["matched_pattern"], "replayed_bff_nonce")

                # Analyst role hợp lệ cho require_analyst_auth nhưng 403 ở require_admin_auth
                n2 = "b" * 32
                req_evt = make_req("PATCH", "/api/v1/events/EVT-1", "", b'{"action":"acknowledge"}')
                evt_hash = _hl.sha256(b'{"action":"acknowledge"}').hexdigest()
                analyst_sig = sign_bff_request(svc, "PATCH", "/api/v1/events/EVT-1", evt_hash, ts, n2, "analyst1", "analyst", "current", 1)
                analyst_claims = await call_dep(
                    app_main.require_analyst_auth,
                    req_evt,
                    key_id="current",
                    ts=ts,
                    nonce=n2,
                    sig=analyst_sig,
                    user="analyst1",
                    role="analyst",
                    ver="1",
                )
                self.assertEqual(analyst_claims["sub"], "analyst1")

                n3 = "c" * 32
                analyst_sig3 = sign_bff_request(svc, "PATCH", "/api/v1/events/EVT-1", evt_hash, ts, n3, "analyst1", "analyst", "current", 1)
                with self.assertRaises(HTTPException) as ctx_role:
                    await call_dep(
                        app_main.require_admin_auth,
                        req_evt,
                        key_id="current",
                        ts=ts,
                        nonce=n3,
                        sig=analyst_sig3,
                        user="analyst1",
                        role="analyst",
                        ver="1",
                    )
                self.assertEqual(ctx_role.exception.status_code, 403)

                # Rotation với key_id='previous' hoạt động mượt mà
                n4 = "d" * 32
                prev_sig = sign_bff_request(prev_svc, "PATCH", "/api/v1/events/EVT-1", evt_hash, ts, n4, "soc-admin", "admin", "previous", 1)
                prev_claims = await call_dep(
                    app_main.require_admin_auth,
                    req_evt,
                    key_id="previous",
                    ts=ts,
                    nonce=n4,
                    sig=prev_sig,
                    user="soc-admin",
                    role="admin",
                    ver="1",
                )
                self.assertEqual(prev_claims["key_id"], "previous")

                # Sai method / path / query / body / user / role / ver / key_id đều phải bị 401
                n5 = "e" * 32
                sig5 = sign_bff_request(svc, "POST", "/api/v1/events/EVT-1?ok=1", evt_hash, ts, n5, "soc-admin", "admin", "current", 1)
                tampered_cases = [
                    (make_req("GET", "/api/v1/events/EVT-1", "ok=1", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "soc-admin", "admin", "1"),
                    (make_req("POST", "/api/v1/events/EVT-2", "ok=1", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "soc-admin", "admin", "1"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=2", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "soc-admin", "admin", "1"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=1", b'{"action":"tamper"}'), "current", ts, n5, sig5, "soc-admin", "admin", "1"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=1", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "other-user", "admin", "1"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=1", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "soc-admin", "viewer", "1"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=1", b'{"action":"acknowledge"}'), "current", ts, n5, sig5, "soc-admin", "admin", "2"),
                    (make_req("POST", "/api/v1/events/EVT-1", "ok=1", b'{"action":"acknowledge"}'), "unknown", ts, n5, sig5, "soc-admin", "admin", "1"),
                ]
                for bad_req, kid, bad_ts, bad_n, bad_sig, bad_u, bad_r, bad_v in tampered_cases:
                    with self.assertRaises(HTTPException) as ctx_bad:
                        await call_dep(
                            app_main.require_admin_auth,
                            bad_req,
                            key_id=kid,
                            ts=bad_ts,
                            nonce=bad_n,
                            sig=bad_sig,
                            user=bad_u,
                            role=bad_r,
                            ver=bad_v,
                        )
                    self.assertEqual(ctx_bad.exception.status_code, 401)

                # Timestamp quá hạn (> 30s) -> 401
                expired_ts = ts - 45
                n6 = "f" * 32
                expired_sig = sign_bff_request(svc, "GET", "/api/v1/snapshot", _hl.sha256(b"").hexdigest(), expired_ts, n6, "soc-admin", "admin", "current", 1)
                with self.assertRaises(HTTPException) as ctx_exp:
                    await call_dep(
                        app_main.require_admin_auth,
                        make_req("GET", "/api/v1/snapshot"),
                        key_id="current",
                        ts=expired_ts,
                        nonce=n6,
                        sig=expired_sig,
                        user="soc-admin",
                        role="admin",
                        ver="1",
                    )
                self.assertEqual(ctx_exp.exception.status_code, 401)

                # Legacy X-Service-Token phải bị từ chối 401 + ghi nhận sự kiện BFF-SIGNATURE-FAIL
                with self.assertRaises(HTTPException) as ctx_legacy:
                    await call_dep(
                        app_main.require_admin_auth,
                        make_req("GET", "/api/v1/snapshot"),
                        legacy_tok=svc,
                    )
                self.assertEqual(ctx_legacy.exception.status_code, 401)
                self.assertEqual(recorded_sec_events[-1]["matched_pattern"], "legacy_x_service_token")

                # Redis không khả dụng khi kiểm tra nonce -> fail-closed 503
                err_redis = MagicMock()
                err_redis.set = AsyncMock(side_effect=redis.RedisError("down"))
                app_runtime.redis_client = err_redis
                n7 = "1" * 32
                sig7 = sign_bff_request(svc, "GET", "/api/v1/snapshot", _hl.sha256(b"").hexdigest(), ts, n7, "soc-admin", "admin", "current", 1)
                with self.assertRaises(HTTPException) as ctx_503:
                    await call_dep(
                        app_main.require_admin_auth,
                        make_req("GET", "/api/v1/snapshot"),
                        key_id="current",
                        ts=ts,
                        nonce=n7,
                        sig=sig7,
                        user="soc-admin",
                        role="admin",
                        ver="1",
                    )
                self.assertEqual(ctx_503.exception.status_code, 503)

                # Kiểm tra khả năng chịu lỗi khi đối tượng Header mặc định không phải str truyền thẳng vào
                self.assertIsNone(verify_bff_request_signature(svc, "GET", "/api/v1/snapshot", "", _hl.sha256(b"").hexdigest(), object(), object(), object(), object(), object(), object(), acting_ver=object()))
                self.assertIsNone(verify_bff_request_signature(svc, "GET", "/api/v1/snapshot", "", _hl.sha256(b"").hexdigest(), Header(), Header(), Header(), Header(), Header(), Header(), acting_ver=Header()))
        finally:
            settings.bff_service_token = old_svc
            settings.bff_service_token_previous = old_prev
            settings.bff_key_id = old_kid
            settings.bff_previous_key_id = old_prev_kid
            app_runtime.redis_client = old_redis

    async def test_bff_token_version_revocation_on_demote_delete_and_password_reset(self):
        """Item 1d: BFF requests carrying stale X-Acting-Ver or deleted/demoted user must be rejected 401/403."""
        import hashlib as _hl

        old_svc = settings.bff_service_token
        old_kid = settings.bff_key_id
        old_redis = app_runtime.redis_client

        class NonceRedis:
            def __init__(self):
                self.nonces: set[str] = set()

            async def set(self, key, _val, nx=False, ex=None):
                if nx and key in self.nonces:
                    return False
                self.nonces.add(key)
                return True

        svc = "svc-ver-check-token-2026-0123456"
        settings.bff_service_token = svc
        settings.bff_key_id = "current"
        app_runtime.redis_client = NonceRedis()

        user_row = types.SimpleNamespace(username="ops_member", role="admin", token_version=2)
        db = _FakeUserDB({"ops_member": user_row})

        def make_req(path="/api/v1/snapshot"):
            req = MagicMock()
            req.method = "GET"
            req.url = types.SimpleNamespace(path=path, query="")
            req.client = types.SimpleNamespace(host="172.28.0.14")
            req.state = types.SimpleNamespace(raw_body_sha256=_hl.sha256(b"").hexdigest())
            req.body = AsyncMock(return_value=b"")
            return req

        async def call_bff(dep_fn, user, role, ver, nonce):
            ts = int(time.time())
            req = make_req()
            sig = sign_bff_request(svc, "GET", "/api/v1/snapshot", _hl.sha256(b"").hexdigest(), ts, nonce, user, role, "current", ver)
            return await dep_fn(
                request=req,
                authorization=None,
                x_service_token=None,
                x_bff_key_id="current",
                x_bff_timestamp=str(ts),
                x_bff_nonce=nonce,
                x_bff_signature=sig,
                x_acting_user=user,
                x_acting_role=role,
                x_acting_ver=str(ver),
                db=db,
            )

        try:
            # 1. Valid version=2 + role=admin succeeds
            ok = await call_bff(app_main.require_admin_auth, "ops_member", "admin", 2, "01" * 16)
            self.assertEqual(ok["role"], "admin")
            self.assertEqual(ok["ver"], 2)

            # 2. Password reset bumps token_version -> old BFF token (ver=2) gets 401
            user_row.token_version = 3
            with self.assertRaises(HTTPException) as ctx_pw:
                await call_bff(app_main.require_viewer_auth, "ops_member", "admin", 2, "02" * 16)
            self.assertEqual(ctx_pw.exception.status_code, 401)

            # 3. Demote user to viewer (DB role=viewer, token_version=4):
            #    a) Old ver=3 gets 401
            user_row.role = "viewer"
            user_row.token_version = 4
            with self.assertRaises(HTTPException) as ctx_old_ver:
                await call_bff(app_main.require_admin_auth, "ops_member", "admin", 3, "03" * 16)
            self.assertEqual(ctx_old_ver.exception.status_code, 401)

            #    b) Even with matching ver=4, header X-Acting-Role=admin is ignored -> DB role viewer causes 403 on admin endpoint
            with self.assertRaises(HTTPException) as ctx_demote:
                await call_bff(app_main.require_admin_auth, "ops_member", "admin", 4, "04" * 16)
            self.assertEqual(ctx_demote.exception.status_code, 403)

            #    c) Effective role on viewer endpoint is 'viewer' from DB (not header 'admin')
            v_claims = await call_bff(app_main.require_viewer_auth, "ops_member", "admin", 4, "05" * 16)
            self.assertEqual(v_claims["role"], "viewer")

            # 4. Delete user -> BFF token rejected with 401
            db.users.pop("ops_member")
            with self.assertRaises(HTTPException) as ctx_del:
                await call_bff(app_main.require_viewer_auth, "ops_member", "viewer", 4, "06" * 16)
            self.assertEqual(ctx_del.exception.status_code, 401)

            # 5. Internal service identity (express-ws-bridge) works without DB user row
            svc_claims = await call_bff(app_main.require_viewer_auth, "express-ws-bridge", "viewer", 1, "07" * 16)
            self.assertEqual(svc_claims["sub"], "express-ws-bridge")
            self.assertEqual(svc_claims["role"], "viewer")
        finally:
            settings.bff_service_token = old_svc
            settings.bff_key_id = old_kid
            app_runtime.redis_client = old_redis




if __name__ == "__main__":
    unittest.main()
