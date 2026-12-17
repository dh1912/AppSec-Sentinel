import asyncio
import importlib
import logging
import os
import pathlib
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


def _install_missing_dependency_stubs() -> None:
    """Cho phép chạy test trong môi trường tối giản không có sẵn wheel bên thứ ba."""
    if "pydantic" not in sys.modules:
        try:
            importlib.import_module("pydantic")
        except ModuleNotFoundError:
            pydantic_mod = types.ModuleType("pydantic")
            pydantic_mod.Field = lambda default=None, **_kwargs: (
                _kwargs["default_factory"]() if "default_factory" in _kwargs else default
            )

            class _FakeBaseModel:
                def __init__(self, **kwargs):
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            pydantic_mod.BaseModel = _FakeBaseModel
            sys.modules["pydantic"] = pydantic_mod

    if "pydantic_settings" not in sys.modules:
        try:
            importlib.import_module("pydantic_settings")
        except ModuleNotFoundError:
            ps_mod = types.ModuleType("pydantic_settings")

            class BaseSettings:
                def __init__(self, **overrides):
                    self.model_fields_set: set[str] = set()
                    for name, val in type(self).__dict__.items():
                        if name.startswith("_") or callable(val) or name == "Config":
                            continue
                        env_name = name.upper()
                        if env_name in os.environ:
                            self.model_fields_set.add(env_name)
                            raw = os.environ[env_name]
                            if isinstance(val, bool):
                                setattr(self, name, raw.lower() in ("1", "true", "yes"))
                            elif isinstance(val, int):
                                setattr(self, name, int(raw))
                            else:
                                setattr(self, name, raw)
                        else:
                            setattr(self, name, val)
                    for k, v in overrides.items():
                        setattr(self, k, v)

            ps_mod.BaseSettings = BaseSettings
            sys.modules["pydantic_settings"] = ps_mod

    if "redis" not in sys.modules:
        try:
            importlib.import_module("redis.asyncio")
        except ModuleNotFoundError:
            redis_pkg = types.ModuleType("redis")
            redis_async = types.ModuleType("redis.asyncio")

            class RedisError(Exception):
                pass

            class Redis:
                pass

            redis_async.RedisError = RedisError
            redis_async.Redis = Redis
            redis_async.from_url = lambda *args, **kwargs: MagicMock()
            redis_pkg.asyncio = redis_async
            sys.modules["redis"] = redis_pkg
            sys.modules["redis.asyncio"] = redis_async

    if "sqlalchemy" not in sys.modules:
        try:
            importlib.import_module("sqlalchemy")
        except ModuleNotFoundError:
            sa = types.ModuleType("sqlalchemy")
            sa_ext = types.ModuleType("sqlalchemy.ext")
            sa_async = types.ModuleType("sqlalchemy.ext.asyncio")
            sa_orm = types.ModuleType("sqlalchemy.orm")

            class _FakeCol:
                def __init__(self, *args, **kwargs):
                    self.default = kwargs.get("default")

                def __eq__(self, other):
                    return ("eq", other)

                def __lt__(self, other):
                    return ("lt", other)

                def __le__(self, other):
                    return ("le", other)

                def is_not(self, other):
                    return ("is_not", other)

                def not_in(self, other):
                    return ("not_in", other)

                def nulls_last(self):
                    return self

            class _FakeModel:
                def __init__(self, **kwargs):
                    for cls in reversed(type(self).__mro__):
                        for k, v in cls.__dict__.items():
                            if isinstance(v, _FakeCol) and k not in kwargs:
                                default = v.default() if callable(v.default) else v.default
                                setattr(self, k, default)
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            class _FakeSelect:
                def where(self, *args):
                    return self

                def order_by(self, *args):
                    return self

                def limit(self, *args):
                    return self

            class DeclarativeBase(_FakeModel):
                metadata = MagicMock()

            sa.Boolean = sa.DateTime = sa.Float = sa.Integer = sa.String = sa.Text = lambda *a, **kw: None
            sa.desc = lambda x: x
            sa.func = MagicMock()
            sa.select = lambda *a, **kw: _FakeSelect()
            sa.delete = lambda *a, **kw: _FakeSelect()
            sa.text = lambda x: x
            sa_orm.DeclarativeBase = DeclarativeBase
            sa_orm.Mapped = dict
            sa_orm.mapped_column = lambda *a, **kw: _FakeCol(*a, **kw)
            sa_async.AsyncSession = object
            sa_async.async_sessionmaker = lambda *a, **kw: MagicMock()
            sa_async.create_async_engine = lambda *a, **kw: MagicMock()

            sys.modules["sqlalchemy"] = sa
            sys.modules["sqlalchemy.ext"] = sa_ext
            sys.modules["sqlalchemy.ext.asyncio"] = sa_async
            sys.modules["sqlalchemy.orm"] = sa_orm

    if "watchdog" not in sys.modules:
        try:
            importlib.import_module("watchdog.observers")
        except ModuleNotFoundError:
            wd = types.ModuleType("watchdog")
            wd_events = types.ModuleType("watchdog.events")
            wd_obs = types.ModuleType("watchdog.observers")

            class FileSystemEventHandler:
                pass

            class Observer:
                def schedule(self, *args, **kwargs):
                    pass

                def start(self):
                    pass

                def stop(self):
                    pass

                def join(self, timeout=None):
                    pass

            wd_events.FileSystemEvent = object
            wd_events.FileSystemEventHandler = FileSystemEventHandler
            wd_obs.Observer = Observer
            sys.modules["watchdog"] = wd
            sys.modules["watchdog.events"] = wd_events
            sys.modules["watchdog.observers"] = wd_obs

    if "httpx" not in sys.modules:
        try:
            importlib.import_module("httpx")
        except ModuleNotFoundError:
            hx = types.ModuleType("httpx")
            hx.HTTPError = Exception
            hx.post = MagicMock()
            sys.modules["httpx"] = hx

    if "fastapi" not in sys.modules:
        try:
            importlib.import_module("fastapi")
        except ModuleNotFoundError:
            fa = types.ModuleType("fastapi")
            fa_cors = types.ModuleType("fastapi.middleware.cors")
            fa_mw = types.ModuleType("fastapi.middleware")
            fa_resp = types.ModuleType("fastapi.responses")
            star = types.ModuleType("starlette")
            star_mw = types.ModuleType("starlette.middleware")
            star_base = types.ModuleType("starlette.middleware.base")

            class HTTPException(Exception):
                def __init__(self, status_code=400, detail=""):
                    super().__init__(detail)
                    self.status_code = status_code
                    self.detail = detail

            class JSONResponse:
                def __init__(self, status_code=200, content=None):
                    self.status_code = status_code
                    self.content = content

            class BaseHTTPMiddleware:
                def __init__(self, app, **_kwargs):
                    self.app = app

            class _FakeFastAPI:
                def __init__(self, **_kwargs):
                    self.state = types.SimpleNamespace()

                def add_middleware(self, *a, **kw):
                    pass

                def get(self, *a, **kw):
                    return lambda fn: fn

                def post(self, *a, **kw):
                    return lambda fn: fn

                def patch(self, *a, **kw):
                    return lambda fn: fn

                def delete(self, *a, **kw):
                    return lambda fn: fn

                def websocket(self, *a, **kw):
                    return lambda fn: fn

            fa.Depends = lambda fn=None: fn
            fa.FastAPI = _FakeFastAPI
            fa.Header = lambda default=None: default
            fa.HTTPException = HTTPException
            fa.Request = object
            fa.Response = object
            fa.WebSocket = object
            fa.WebSocketDisconnect = Exception
            fa_cors.CORSMiddleware = object
            fa_resp.JSONResponse = JSONResponse
            star_base.BaseHTTPMiddleware = BaseHTTPMiddleware
            sys.modules["fastapi"] = fa
            sys.modules["fastapi.middleware"] = fa_mw
            sys.modules["fastapi.middleware.cors"] = fa_cors
            sys.modules["fastapi.responses"] = fa_resp
            sys.modules["starlette"] = star
            sys.modules["starlette.middleware"] = star_mw
            sys.modules["starlette.middleware.base"] = star_base


_install_missing_dependency_stubs()

import redis.asyncio as redis  # noqa: E402
from fastapi import HTTPException  # noqa: E402
import app.main as app_main  # noqa: E402
from app.agent.fim_watcher import (  # noqa: E402
    IntegrityEventHandler,
    compute_sha256,
    is_path_within_watch_roots,
    scan_fim_baselines_now,
    sync_fim_baselines_with_db,
)
from app.core.config import Settings, settings  # noqa: E402
from app.core.db import BlockedIpModel, DetectionRuleModel, FimBaselineModel, VulnFindingModel  # noqa: E402
from app.core.security import is_request_https, redact_sensitive_text  # noqa: E402
from app.engine.detector import DetectionEngine, HttpLogInput  # noqa: E402
from app.engine.vuln_scanner import (  # noqa: E402
    VulnReportItem,
    VulnScanError,
    _parse_pip_audit_output,
    audit_python_dependencies_async,
)
from app.enforcer.firewall import FirewallEnforcer  # noqa: E402
from app.middleware.http_collector import (  # noqa: E402
    HttpSecurityCollectorMiddleware,
    is_control_plane_path,
)


class _ScalarList:
    def __init__(self, items):
        self._items = items

    def scalars(self):
        return self

    def all(self):
        return list(self._items)

    def scalar_one_or_none(self):
        return self._items[0] if self._items else None

    def scalar_one(self):
        return self._items[0] if self._items else 0


class SecurityRegressionTests(unittest.IsolatedAsyncioTestCase):
    def test_url_and_payload_redaction_masks_query_secrets(self):
        raw_url = (
            "/api/v1/orders?id=1' UNION SELECT password FROM users--&"
            "token=tok_live_987654&api_key=ak_prod_12345&password=MySecretPass123&"
            "access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturepart"
        )
        redacted = redact_sensitive_text(raw_url)
        self.assertNotIn("tok_live_987654", redacted)
        self.assertNotIn("ak_prod_12345", redacted)
        self.assertNotIn("MySecretPass123", redacted)
        self.assertNotIn("signaturepart", redacted)
        self.assertIn("UNION SELECT", redacted)
        self.assertIn("token=[REDACTED]", redacted)
        self.assertIn("api_key=[REDACTED]", redacted)
        self.assertIn("password=[REDACTED]", redacted)

    def test_production_startup_requires_tls_and_trusted_proxies(self):
        bad_tls = Settings(
            app_env="production",
            soc_admin_password="SuperStrongPassword!2026",
            soc_token_secret="a" * 40,
            fim_agent_token="b" * 24,
            database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
            redis_url="redis://:realprodredis@redis:6379/0",
            require_https_in_production=True,
            tls_terminated_by_proxy=True,
            trusted_proxies=[],
        )
        with self.assertRaises(RuntimeError):
            bad_tls.validate_startup_security()

        self.assertTrue(
            is_request_https("http", "172.20.0.10", "https", ["172.16.0.0/12"])
        )
        self.assertFalse(
            is_request_https("http", "203.0.113.5", "https", ["172.16.0.0/12"])
        )

    async def test_detector_redacts_endpoint_and_defers_blocked_status(self):
        bf_rule = DetectionRuleModel(
            id="RULE-BF-01",
            name="Brute-force Login",
            attack_type="Brute-force",
            mechanism="Redis ZSET",
            threshold_value=2,
            window_seconds=60,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=30,
        )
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

        added_objects = []
        db = MagicMock()
        db.add = lambda obj: added_objects.append(obj)
        db.commit = AsyncMock()

        async def fake_execute(_stmt):
            return _ScalarList([sqli_rule, bf_rule])

        db.execute = fake_execute

        pipe = MagicMock()
        pipe.zremrangebyscore = MagicMock()
        pipe.zadd = MagicMock()
        pipe.zcard = MagicMock()
        pipe.expire = MagicMock()
        pipe.execute = AsyncMock(return_value=[0, 1, 2, True])
        redis_mock = MagicMock()
        redis_mock.pipeline = MagicMock(return_value=pipe)

        engine = DetectionEngine(redis_mock)

        finding = await engine.inspect_request(
            db,
            HttpLogInput(
                source_ip="203.0.113.50",
                method="GET",
                endpoint="/api/v1/users?id=1' UNION SELECT 1,2--&token=supersecret_tok&api_key=ak_123",
                payload="password=RawPass99&q=1' UNION SELECT 1,2--",
                status_code=200,
            ),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.status, "Logged")
        self.assertFalse(finding.auto_blocked)
        self.assertTrue(finding.should_auto_block)
        self.assertNotIn("supersecret_tok", finding.endpoint)
        self.assertNotIn("ak_123", finding.endpoint)
        self.assertNotIn("RawPass99", finding.payload)
        self.assertNotIn("supersecret_tok", added_objects[0].endpoint)

        bf_finding = await engine.inspect_request(
            db,
            HttpLogInput(
                source_ip="203.0.113.51",
                method="POST",
                endpoint="/api/v1/auth/login?token=secret_q",
                payload='{"password":"bad_password"}',
                status_code=401,
            ),
        )
        self.assertIsNotNone(bf_finding)
        self.assertEqual(bf_finding.attack_type, "Brute-force")
        self.assertNotIn("bad_password", bf_finding.payload)
        self.assertNotIn("secret_q", bf_finding.endpoint)

    async def test_control_plane_segment_boundaries_production_https_and_proxy_protection(self):
        # Kiểm tra ranh giới route chính xác thay vì startswith rộng
        self.assertFalse(is_control_plane_path("/api/v1/auth/login"))
        self.assertFalse(is_control_plane_path("/api/v1/fim-public/healthcheck"))
        self.assertFalse(is_control_plane_path("/api/v1/events-demo"))
        self.assertTrue(is_control_plane_path("/api/v1/auth/status"))
        self.assertTrue(is_control_plane_path("/api/v1/health"))
        self.assertTrue(is_control_plane_path("/api/v1/fim/1/restore"))
        self.assertTrue(is_control_plane_path("/api/v1/firewall/resync"))

        redis_mock = MagicMock()
        redis_mock.exists = AsyncMock(return_value=0)
        redis_mock.publish = AsyncMock()
        mw = HttpSecurityCollectorMiddleware(app=MagicMock(), redis_client=redis_mock)

        # Kiểm tra production chặn /api/v1/auth/login qua HTTP không tin cậy (403)
        old_env = settings.app_env
        old_req_https = settings.require_https_in_production
        old_proxies = list(settings.trusted_proxies)
        try:
            settings.app_env = "production"
            settings.require_https_in_production = True
            settings.trusted_proxies = ["172.20.0.10"]

            plain_req = MagicMock()
            plain_req.method = "POST"
            plain_req.headers = {"x-forwarded-proto": "https"}
            plain_req.client = MagicMock(host="203.0.113.77")
            plain_req.url = MagicMock(path="/api/v1/auth/login", scheme="http", query="")
            plain_res = await mw.dispatch(plain_req, AsyncMock())
            self.assertEqual(plain_res.status_code, 403)
        finally:
            settings.app_env = old_env
            settings.require_https_in_production = old_req_https
            settings.trusted_proxies = old_proxies

        # Kiểm tra login route qua development vẫn được giám sát và redaction
        req = MagicMock()
        req.method = "POST"
        req.headers = {"content-length": "32"}
        req.client = MagicMock(host="203.0.113.77")
        req.url = MagicMock(path="/api/v1/auth/login", scheme="http", query="token=q_secret_123")

        async def _stream():
            yield b'{"password":"SuperSecretLogin"}'

        req.stream = _stream
        call_next = AsyncMock(return_value=MagicMock(status_code=401))
        db_ctx = MagicMock()
        db_ctx.__aenter__ = AsyncMock(return_value=MagicMock())
        db_ctx.__aexit__ = AsyncMock(return_value=False)

        captured_events = []

        async def fake_inspect(_self, db, event, is_whitelisted=False):
            captured_events.append(event)
            return None

        with (
            patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
            patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
            patch("app.middleware.http_collector.DetectionEngine.inspect_request", fake_inspect),
        ):
            res = await mw.dispatch(req, call_next)

        self.assertEqual(res.status_code, 401)
        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0].status_code, 401)
        self.assertNotIn("q_secret_123", captured_events[0].endpoint)
        self.assertNotIn("SuperSecretLogin", captured_events[0].payload)

        # Kiểm tra proxy IP tin cậy không bao giờ bị auto-block
        enforcer = FirewallEnforcer(redis_mock)
        settings.trusted_proxies = ["172.20.0.10"]
        try:
            blocked, _note, status = await enforcer.block_ip(
                db=MagicMock(),
                ip="172.20.0.10",
                reason="Auto rule proxy check",
                trigger_type="Auto-Rule",
            )
            self.assertFalse(blocked)
            self.assertEqual(status, "trusted_proxy_protected")
        finally:
            settings.trusted_proxies = old_proxies

    async def test_concurrent_atomic_rate_limit_and_bounded_fallback(self):
        state = {"count": 0}

        async def fake_eval(_script, _numkeys, _key, _now, _cutoff, limit, _member, _ttl):
            if state["count"] >= int(limit):
                return 0
            state["count"] += 1
            return 1

        old_limit = settings.auth_rate_limit_per_min
        old_redis = app_main.redis_client
        try:
            settings.auth_rate_limit_per_min = 5
            fake_redis = MagicMock()
            fake_redis.eval = fake_eval
            app_main.redis_client = fake_redis

            async def _attempt():
                try:
                    await app_main._enforce_auth_rate_limit("198.51.100.42")
                    return "ok"
                except HTTPException as exc:
                    return f"err:{exc.status_code}"

            results = await asyncio.gather(*[_attempt() for _ in range(9)])
            self.assertEqual(results.count("ok"), 5)
            self.assertEqual(results.count("err:429"), 4)

            # Fallback khi Redis lỗi phải bị giới hạn kích thước map
            app_main.auth_attempts_fallback.clear()
            fake_redis_down = MagicMock()
            fake_redis_down.eval = AsyncMock(side_effect=redis.RedisError("down"))
            app_main.redis_client = fake_redis_down
            with patch.object(app_main, "MAX_FALLBACK_RATE_BUCKETS", 10):
                for i in range(15):
                    await app_main._enforce_auth_rate_limit(f"203.0.113.{i}")
                self.assertLessEqual(len(app_main.auth_attempts_fallback), 10)
        finally:
            settings.auth_rate_limit_per_min = old_limit
            app_main.redis_client = old_redis
            app_main.auth_attempts_fallback.clear()

    async def test_firewall_enforcer_unblock_redis_failure_and_reaper_logging(self):
        redis_mock = MagicMock()
        redis_mock.sismember = AsyncMock(return_value=False)
        redis_mock.sadd = AsyncMock()
        redis_mock.setex = AsyncMock(side_effect=redis.RedisError("Redis down"))
        redis_mock.delete = AsyncMock(side_effect=redis.RedisError("Redis delete failure"))

        existing_block = BlockedIpModel(
            ip="198.51.100.88",
            reason="Test",
            enforcement_status="nginx_conf_synced",
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        )

        db = MagicMock()
        db.get = AsyncMock(side_effect=lambda model, _key: existing_block if model is BlockedIpModel else None)
        db.add = MagicMock()
        db.delete = AsyncMock()
        db.commit = AsyncMock()
        db.execute = AsyncMock(return_value=_ScalarList([existing_block]))

        enforcer = FirewallEnforcer(redis_mock)
        old_blocklist_path = settings.nginx_blocklist_path
        old_iptables = settings.enable_iptables
        try:
            settings.nginx_blocklist_path = "/dev/null/cannot_write/blocked_ips.conf"
            settings.enable_iptables = False
            blocked, note, status = await enforcer.block_ip(
                db=db,
                ip="198.51.100.88",
                reason="Test failure rollback",
                layer="Firewall iptables",
                ttl_seconds=600,
            )
            self.assertFalse(blocked)
            self.assertEqual(status, "block_failed")
            self.assertIsNotNone(note)
            db.add.assert_not_called()

            # Khi Redis delete lỗi trong unblock_ip, không được trả về ok=True
            unblock_ok, unblock_status, unblock_note = await enforcer.unblock_ip(db=db, ip="198.51.100.88")
            self.assertFalse(unblock_ok)
            self.assertEqual(unblock_status, "unblock_redis_failed")
            self.assertIsNotNone(unblock_note)
            self.assertEqual(existing_block.enforcement_status, "unblock_redis_failed")

            # Khi Redis delete lỗi trong reap_expired_blocks, phải ghi log và giữ lại DB row để retry
            with self.assertLogs("appsec.enforcer", level=logging.ERROR) as cm:
                reaped = await enforcer.reap_expired_blocks(db)
            self.assertEqual(reaped, 0)
            self.assertTrue(any("Redis delete failed" in line for line in cm.output))
            db.delete.assert_not_called()
        finally:
            settings.nginx_blocklist_path = old_blocklist_path
            settings.enable_iptables = old_iptables

    async def test_vuln_scanner_composite_keys_and_resolved_transition(self):
        sample_json = (
            '{"dependencies":['
            '{"name":"pkg-a","version":"1.0.0","vulns":[{"id":"CVE-2025-0001","description":"Shared CVE A"}]},'
            '{"name":"pkg-b","version":"2.0.0","vulns":[{"id":"CVE-2025-0001","description":"Shared CVE B","severity":[{"score":9.4}]}]}'
            "]}"
        )
        findings = _parse_pip_audit_output(sample_json, datetime.now(timezone.utc).isoformat())
        self.assertEqual(len(findings), 2)
        self.assertIsNone(findings[0].cvss)
        self.assertEqual(findings[0].severity, "Unknown")
        self.assertEqual(findings[1].cvss, 9.4)
        self.assertEqual(findings[1].severity, "Critical")

        # Kiểm tra upsert đa gói trùng CVE và chuyển trạng thái Resolved cho lỗ hổng đã vá
        stale_row = VulnFindingModel(
            id=1,
            finding_key="CVE-2024-9999::oldpkg==0.1",
            cve_id="CVE-2024-9999",
            title="Old fixed vuln",
            component="oldpkg==0.1",
            cvss=7.5,
            severity="High",
            remediation="Upgrade",
            status="Open",
        )
        added = []
        db = MagicMock()
        db.execute = AsyncMock(return_value=_ScalarList([stale_row]))
        db.add = lambda obj: added.append(obj)
        db.commit = AsyncMock()

        scan_items = [
            VulnReportItem(
                cve_id="CVE-2025-0001",
                title="Shared CVE A",
                component="pkg-a==1.0.0",
                cvss=None,
                severity="Unknown",
                remediation="Upgrade A",
                detected_at=datetime.now(timezone.utc).isoformat(),
            ),
            VulnReportItem(
                cve_id="CVE-2025-0001",
                title="Shared CVE B",
                component="pkg-b==2.0.0",
                cvss=9.4,
                severity="Critical",
                remediation="Upgrade B",
                detected_at=datetime.now(timezone.utc).isoformat(),
            ),
        ]
        with patch("app.main.audit_python_dependencies_async", AsyncMock(return_value=scan_items)):
            res = await app_main.run_vuln_scan(db=db, _admin={"sub": "soc-admin"})

        self.assertEqual(res["added_count"], 2)
        self.assertEqual(res["resolved_count"], 1)
        self.assertEqual(stale_row.status, "Resolved")
        self.assertEqual({row.finding_key for row in added}, {"CVE-2025-0001::pkg-a==1.0.0", "CVE-2025-0001::pkg-b==2.0.0"})

        fake_proc = MagicMock()
        fake_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError())
        fake_proc.kill = MagicMock()
        fake_proc.wait = AsyncMock()
        with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)):
            with self.assertRaises(VulnScanError):
                await audit_python_dependencies_async("requirements.txt")
        fake_proc.kill.assert_called_once()

    async def test_fim_pending_approval_symlink_bounds_and_deduplication(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            watch_dir = os.path.join(tmpdir, "watched")
            outside_dir = os.path.join(tmpdir, "outside")
            os.makedirs(watch_dir, exist_ok=True)
            os.makedirs(outside_dir, exist_ok=True)

            inside_file = os.path.join(watch_dir, "nginx.conf")
            outside_file = os.path.join(outside_dir, "secret.txt")
            escape_link = os.path.join(watch_dir, "escape_link.txt")
            with open(inside_file, "w", encoding="utf-8") as fh:
                fh.write("initial content")
            with open(outside_file, "w", encoding="utf-8") as fh:
                fh.write("outside content")
            os.symlink(outside_file, escape_link)

            ok_in, resolved_in = is_path_within_watch_roots(inside_file, [watch_dir])
            ok_out, _ = is_path_within_watch_roots(outside_file, [watch_dir])
            ok_link, _ = is_path_within_watch_roots(escape_link, [watch_dir])
            ok_tmp, _ = is_path_within_watch_roots(os.path.join(watch_dir, "blocked_ips.conf.tmp"), [watch_dir])

            self.assertTrue(ok_in)
            self.assertFalse(ok_out)
            self.assertFalse(ok_link)
            self.assertFalse(ok_tmp)

            # Tệp mới khi khởi động KHÔNG được auto-verify mà phải là PendingApproval
            added_boot = []
            db_boot = MagicMock()
            db_boot.execute = AsyncMock(return_value=_ScalarList([]))
            db_boot.add = lambda obj: added_boot.append(obj)
            db_boot.commit = AsyncMock()
            boot_baselines = await sync_fim_baselines_with_db(db_boot, [watch_dir])
            self.assertEqual(boot_baselines, {})
            fim_records = [o for o in added_boot if isinstance(o, FimBaselineModel)]
            self.assertEqual(len(fim_records), 1)
            self.assertEqual(fim_records[0].status, "PendingApproval")
            self.assertEqual(fim_records[0].baseline_sha256, "")

            # Quét thực tế khi đã được Verified -> Modified
            initial_hash = compute_sha256(resolved_in)
            row = FimBaselineModel(
                file_path=resolved_in,
                service_name="Nginx",
                baseline_sha256=initial_hash,
                current_sha256=initial_hash,
                status="Verified",
                last_checked=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
            with open(resolved_in, "w", encoding="utf-8") as fh:
                fh.write("tampered content!")

            db = MagicMock()
            db.execute = AsyncMock(return_value=_ScalarList([row]))
            db.add = MagicMock()
            db.commit = AsyncMock()
            redis_mock = MagicMock()
            redis_mock.publish = AsyncMock()
            baselines = {resolved_in: initial_hash}

            summary = await scan_fim_baselines_now(db, baselines, redis_mock)
            self.assertEqual(summary["checked_count"], 1)
            self.assertEqual(summary["modified_count"], 1)
            self.assertEqual(row.status, "Modified")
            self.assertEqual(row.baseline_sha256, initial_hash)

            # Kiểm tra deduplicate sự kiện watcher
            posted = []
            handler = IntegrityEventHandler(
                baselines=baselines,
                ingest_url="http://127.0.0.1:8000/api/v1/fim-alert",
                fim_token="test-token",
                watch_paths=[watch_dir],
            )
            with patch("app.agent.fim_watcher.httpx.post", side_effect=lambda *a, **kw: posted.append(kw["json"])):
                handler._check_path_integrity(inside_file, "Modified")
                handler._check_path_integrity(inside_file, "Modified")
                self.assertEqual(len(posted), 1)

    async def test_db_retention_prunes_expired_and_capped_events(self):
        res1 = MagicMock(rowcount=3)
        cnt = _ScalarList([settings.max_attack_events + 5])
        res2 = MagicMock(rowcount=5)
        db = MagicMock()
        db.execute = AsyncMock(side_effect=[res1, cnt, res2])
        db.commit = AsyncMock()
        deleted = await app_main.enforce_db_retention(db)
        self.assertEqual(deleted, 8)
        db.commit.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
