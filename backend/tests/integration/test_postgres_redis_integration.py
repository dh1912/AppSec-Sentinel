"""Bộ kiểm thử tích hợp thực tế với PostgreSQL 16 và Redis 7 (gắn marker pytest.mark.integration).

Chạy trong CI hoặc qua Docker Compose:
    docker compose -f backend/docker-compose.yml --profile ci up --build --abort-on-container-exit integration-test
    pytest backend/tests/integration -m integration -v
"""

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

try:
    import pytest

    integration_mark = pytest.mark.integration
except ImportError:  # pragma: no cover - tương thích môi trường chỉ có unittest chuẩn
    def integration_mark(obj):
        return obj


def _live_env_available() -> tuple[bool, str]:
    db_url = (os.getenv("DATABASE_URL") or "").strip()
    redis_url = (os.getenv("REDIS_URL") or "").strip()
    if not db_url or not redis_url:
        return False, "Chưa cấu hình DATABASE_URL / REDIS_URL thật để chạy integration test."
    if not db_url.startswith("postgresql"):
        return False, "DATABASE_URL phải trỏ tới PostgreSQL thật."
    try:
        import httpx  # noqa: F401
        import redis.asyncio  # noqa: F401
        import sqlalchemy  # noqa: F401
    except ImportError as exc:
        return False, f"Thiếu thư viện chạy integration test: {exc}"
    return True, ""


_READY, _SKIP_REASON = _live_env_available()


@integration_mark
@unittest.skipUnless(_READY, _SKIP_REASON)
class PostgresRedisIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import redis.asyncio as redis_async
        import app.deps as app_deps
        import app.main as app_main
        import app.runtime as app_runtime
        from app.core.config import settings
        from app.core.db import engine, init_db
        from app.middleware.http_collector import HttpSecurityCollectorMiddleware

        self._tmpdir = tempfile.TemporaryDirectory()
        self._old_blocklist_path = settings.nginx_blocklist_path
        settings.nginx_blocklist_path = os.path.join(self._tmpdir.name, "blocked_ips.conf")

        fresh_redis = redis_async.from_url(settings.redis_url, decode_responses=True)
        app_runtime.redis_client = fresh_redis
        app_main.redis_client = fresh_redis
        app_deps.redis_client = fresh_redis

        self.app = app_main.app
        # Update middleware config (before stack build) and live middleware instance (after stack build)
        for mw in getattr(self.app, "user_middleware", []) or []:
            if getattr(mw, "cls", None) is HttpSecurityCollectorMiddleware:
                mw_kwargs = getattr(mw, "kwargs", None)
                if isinstance(mw_kwargs, dict) and "redis_client" in mw_kwargs:
                    mw_kwargs["redis_client"] = fresh_redis
                mw_options = getattr(mw, "options", None)
                if isinstance(mw_options, dict) and "redis_client" in mw_options:
                    mw_options["redis_client"] = fresh_redis

        node = getattr(self.app, "middleware_stack", None)
        while node is not None:
            if isinstance(node, HttpSecurityCollectorMiddleware):
                node.redis = fresh_redis
            node = getattr(node, "app", None)

        await engine.dispose()
        await init_db()
        self.redis = fresh_redis
        self.admin_password = settings.soc_admin_password

    async def asyncTearDown(self):
        from app.core.config import settings
        from app.core.db import engine

        try:
            if getattr(self, "redis", None) is not None:
                await self.redis.aclose()
        finally:
            await engine.dispose()
            settings.nginx_blocklist_path = self._old_blocklist_path
            self._tmpdir.cleanup()

    def test_01_alembic_upgrade_downgrade_upgrade_cycle(self):
        alembic_ini = BACKEND_ROOT / "alembic.ini"
        for cmd in (
            [sys.executable, "-m", "alembic", "-c", str(alembic_ini), "upgrade", "head"],
            [sys.executable, "-m", "alembic", "-c", str(alembic_ini), "downgrade", "base"],
            [sys.executable, "-m", "alembic", "-c", str(alembic_ini), "upgrade", "head"],
        ):
            res = subprocess.run(cmd, cwd=str(BACKEND_ROOT), capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, msg=f"Command failed: {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    async def test_02_login_rbac_and_bff_nonce_replay_protection(self):
        import httpx
        from app.core.config import settings
        from app.core.security import sign_bff_request

        transport = httpx.ASGITransport(app=self.app)
        async with httpx.AsyncClient(transport=transport, base_url="https://localhost") as client:
            login_res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": self.admin_password},
            )
            self.assertEqual(login_res.status_code, 200, login_res.text)
            admin_token = login_res.json()["token"]
            admin_headers = {"Authorization": f"Bearer {admin_token}"}

            # Tạo tài khoản viewer để xác minh phân quyền RBAC trên PostgreSQL thật
            viewer_name = f"it_viewer_{int(time.time())}"
            create_res = await client.post(
                "/api/v1/users",
                headers=admin_headers,
                json={"username": viewer_name, "password": "ViewerStrong!2026", "role": "viewer"},
            )
            self.assertIn(create_res.status_code, (200, 201), create_res.text)

            v_login = await client.post(
                "/api/v1/auth/login",
                json={"username": viewer_name, "password": "ViewerStrong!2026"},
            )
            self.assertEqual(v_login.status_code, 200, v_login.text)
            v_headers = {"Authorization": f"Bearer {v_login.json()['token']}"}

            self.assertEqual((await client.get("/api/v1/snapshot", headers=v_headers)).status_code, 200)
            self.assertEqual((await client.get("/api/v1/audit", headers=v_headers)).status_code, 403)
            self.assertEqual((await client.get("/api/v1/audit", headers=admin_headers)).status_code, 200)

            # Kiểm tra chống replay nonce BFF trên Redis thật nếu BFF_SERVICE_TOKEN được cấu hình
            if settings.bff_service_token.strip():
                ts = int(time.time())
                nonce = f"{int(time.time() * 1000):032x}"[-32:]
                body_hash = hashlib.sha256(b"").hexdigest()
                sig = sign_bff_request(
                    settings.bff_service_token.strip(),
                    "GET",
                    "/api/v1/snapshot",
                    body_hash,
                    ts,
                    nonce,
                    "soc-admin",
                    "admin",
                    settings.bff_key_id,
                    1,
                )
                bff_headers = {
                    "X-BFF-Key-Id": settings.bff_key_id,
                    "X-BFF-Timestamp": str(ts),
                    "X-BFF-Nonce": nonce,
                    "X-BFF-Signature": sig,
                    "X-Acting-User": "soc-admin",
                    "X-Acting-Role": "admin",
                    "X-Acting-Ver": "1",
                }
                first = await client.get("/api/v1/snapshot", headers=bff_headers)
                second = await client.get("/api/v1/snapshot", headers=bff_headers)
                self.assertEqual(first.status_code, 200, first.text)
                self.assertEqual(second.status_code, 401, second.text)

    async def test_03_manual_block_whitelist_neg_cache_and_ttl_reaper(self):
        import httpx
        from sqlalchemy import select
        from app.core.config import settings
        from app.core.db import AsyncSessionLocal, BlockedIpModel
        from app.enforcer.firewall import FirewallEnforcer

        target_ip = "203.0.113.241"
        wl_ip = "203.0.113.242"

        transport = httpx.ASGITransport(app=self.app)
        async with httpx.AsyncClient(transport=transport, base_url="https://localhost") as client:
            token = (
                await client.post("/api/v1/auth/login", json={"username": "admin", "password": self.admin_password})
            ).json()["token"]
            headers = {"Authorization": f"Bearer {token}"}

            # Chặn IP thủ công -> xác nhận Redis + blocked_ips.conf
            blk = await client.post(
                "/api/v1/firewall/block",
                headers=headers,
                json={"ip": target_ip, "reason": "integration-test", "layer": "WAF Nginx", "ttl_minutes": 30},
            )
            self.assertEqual(blk.status_code, 200, blk.text)
            self.assertTrue(await self.redis.exists(f"sentinel:blocked:{target_ip}"))
            blocklist_content = pathlib.Path(settings.nginx_blocklist_path).read_text(encoding="utf-8")
            self.assertIn(f"deny {target_ip};", blocklist_content)

            # Kiểm tra TTL reaper gỡ IP hết hạn khỏi DB, Redis và blocked_ips.conf
            async with AsyncSessionLocal() as db:
                row = (await db.execute(select(BlockedIpModel).where(BlockedIpModel.ip == target_ip))).scalar_one()
                row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
                await db.commit()
                reaped = await FirewallEnforcer(self.redis).reap_expired_blocks(db)
            self.assertGreaterEqual(reaped, 1)
            self.assertFalse(await self.redis.exists(f"sentinel:blocked:{target_ip}"))
            self.assertNotIn(f"deny {target_ip};", pathlib.Path(settings.nginx_blocklist_path).read_text(encoding="utf-8"))

            # Kiểm tra thêm whitelist xóa ngay negative cache sentinel:wl_neg:*
            await self.redis.setex(f"sentinel:wl_neg:{wl_ip}", 60, "1")
            wl_res = await client.post(
                "/api/v1/firewall/whitelist",
                headers=headers,
                json={"ip": wl_ip, "label": "IT Whitelist"},
            )
            self.assertEqual(wl_res.status_code, 200, wl_res.text)
            self.assertFalse(await self.redis.exists(f"sentinel:wl_neg:{wl_ip}"))
            self.assertTrue(await self.redis.sismember("sentinel:whitelist", wl_ip))

    async def test_04_attack_payload_pre_app_403_and_persisted_event(self):
        import httpx
        from sqlalchemy import select
        from app.core.db import AsyncSessionLocal, AttackEventModel
        from app.engine.detector import invalidate_rules_cache

        attacker_ip = "198.51.100.244"
        invalidate_rules_cache()
        await self.redis.delete(f"sentinel:blocked:{attacker_ip}")
        await self.redis.srem("sentinel:whitelist", attacker_ip)
        transport = httpx.ASGITransport(app=self.app)
        async with httpx.AsyncClient(transport=transport, base_url="https://localhost") as client:
            res = await client.get(
                "/api/v1/public-probe?q=1' UNION SELECT 1,2--",
                headers={"X-Forwarded-For": attacker_ip},
            )
        self.assertEqual(res.status_code, 403, res.text)
        body = res.json()
        self.assertIn("event_code", body)
        async with AsyncSessionLocal() as db:
            row = (
                await db.execute(select(AttackEventModel).where(AttackEventModel.event_code == body["event_code"]))
            ).scalar_one_or_none()
            self.assertIsNotNone(row)
            self.assertEqual(row.attack_type, "SQLi")

    async def test_05_fim_leader_failover_real_redis(self):
        import app.main as app_main

        await self.redis.delete(app_main.FIM_LEADER_KEY)
        acquired_w1 = await app_main.acquire_fim_leader_lock("it-worker-1")
        acquired_w2_while_held = await app_main.acquire_fim_leader_lock("it-worker-2")
        self.assertTrue(acquired_w1)
        self.assertFalse(acquired_w2_while_held)

        # Giải phóng lock của w1 -> w2 tiếp quản ngay lập tức
        await self.redis.eval(app_main.FIM_LEADER_RELEASE_LUA, 1, app_main.FIM_LEADER_KEY, "it-worker-1")
        acquired_w2_after = await app_main.acquire_fim_leader_lock("it-worker-2")
        self.assertTrue(acquired_w2_after)
        await self.redis.eval(app_main.FIM_LEADER_RELEASE_LUA, 1, app_main.FIM_LEADER_KEY, "it-worker-2")

    async def test_06_concurrent_totp_login_only_one_succeeds(self):
        import asyncio
        import time
        import httpx
        from app.core.config import settings
        from app.core.db import AsyncSessionLocal, UserAccountModel
        from app.core.security import _compute_totp_at, encrypt_totp_secret, generate_totp_secret, hash_password

        username = "it_totp_race"
        password = "RaceTestPassword!2026"
        totp_secret = generate_totp_secret()
        salt_b64, hash_b64 = hash_password(password)
        async with AsyncSessionLocal() as db:
            existing = await db.get(UserAccountModel, username)
            if existing:
                await db.delete(existing)
                await db.commit()
            db.add(
                UserAccountModel(
                    username=username,
                    password_hash_b64=hash_b64,
                    salt_b64=salt_b64,
                    role="analyst",
                    totp_enabled=True,
                    totp_secret=encrypt_totp_secret(totp_secret, settings.totp_encryption_key),
                    recovery_codes_json="[]",
                    last_used_totp_step=0,
                    token_version=1,
                )
            )
            await db.commit()

        totp_code = _compute_totp_at(totp_secret, int(time.time()) // 30)
        transport = httpx.ASGITransport(app=self.app)
        async with httpx.AsyncClient(transport=transport, base_url="https://localhost") as client:
            async def _login_once():
                return await client.post(
                    "/api/v1/auth/login",
                    json={"username": username, "password": password, "totp_code": totp_code},
                    headers={"X-Forwarded-For": "198.51.100.250"},
                )

            res1, res2 = await asyncio.gather(_login_once(), _login_once())
        self.assertEqual(sorted([res1.status_code, res2.status_code]), [200, 401])

