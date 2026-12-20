"""Smoke tests across every FastAPI route, RBAC matrix, Redis-error fallback, logout revoke, and WebSocket /ws/alerts."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
import types
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException, WebSocketDisconnect  # noqa: E402
import redis.asyncio as redis  # noqa: E402
from security_harness import (  # noqa: E402
    BaseSecurityTestCase,
    _ScalarList,
    app_deps,
    app_main,
    make_hermetic_db_session_factory,
    make_hermetic_redis_mock,
)
import app.runtime as app_runtime  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.security import create_bearer_token, verify_bearer_token  # noqa: E402
from app.routers import alerts, auth, fim, firewall, ws  # noqa: E402

# Explicit HTTP route access-control allowlists (source of truth for smoke RBAC checks).
SCHEMA_DOCS_PATHS = frozenset({"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"})

PUBLIC_ROUTES = frozenset(
    {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/health/details"),
        ("GET", "/metrics"),
        ("GET", "/api/v1/auth/status"),
        ("POST", "/api/v1/auth/setup"),
        ("POST", "/api/v1/auth/login"),
    }
)

VIEWER_ROUTES = frozenset(
    {
        ("GET", "/api/v1/events"),
        ("GET", "/api/v1/snapshot"),
        ("POST", "/api/v1/auth/logout"),
        ("POST", "/api/v1/auth/password"),
        ("POST", "/api/v1/auth/2fa/setup"),
        ("POST", "/api/v1/auth/2fa/verify"),
        ("POST", "/api/v1/auth/ws-ticket"),
    }
)

ANALYST_ROUTES = frozenset(
    {
        ("PATCH", "/api/v1/events/{event_id}"),
        ("POST", "/api/v1/vulns/scan"),
        ("PATCH", "/api/v1/vulns/{vuln_id}"),
        ("POST", "/api/v1/fim/scan"),
    }
)

ADMIN_ROUTES = frozenset(
    {
        ("POST", "/api/v1/ingest"),
        ("GET", "/api/v1/audit"),
        ("POST", "/api/v1/firewall/block"),
        ("DELETE", "/api/v1/firewall/block/{ip}"),
        ("POST", "/api/v1/firewall/resync"),
        ("POST", "/api/v1/firewall/whitelist"),
        ("DELETE", "/api/v1/firewall/whitelist/{ip}"),
        ("GET", "/api/v1/users"),
        ("POST", "/api/v1/users"),
        ("PATCH", "/api/v1/users/{username}"),
        ("POST", "/api/v1/users/{username}/password"),
        ("DELETE", "/api/v1/users/{username}"),
        ("PATCH", "/api/v1/rules/{rule_id}"),
        ("POST", "/api/v1/fim"),
        ("POST", "/api/v1/fim/{fim_id}/restore"),
    }
)

FIM_OR_ADMIN_ROUTES = frozenset(
    {
        ("POST", "/api/v1/fim-alert"),
    }
)

ALL_CLASSIFIED_HTTP_ROUTES = PUBLIC_ROUTES | VIEWER_ROUTES | ANALYST_ROUTES | ADMIN_ROUTES | FIM_OR_ADMIN_ROUTES
SUPPORTED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})


def _join_route_prefix(prefix: str, path: str) -> str:
    clean_prefix = (prefix or "").rstrip("/")
    clean_path = path or ""
    if not clean_prefix:
        return clean_path or "/"
    if not clean_path or clean_path == "/":
        return clean_prefix
    if clean_path == clean_prefix or clean_path.startswith(f"{clean_prefix}/"):
        return clean_path
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path
    return f"{clean_prefix}{clean_path}"


def _format_ops(ops: set[tuple[str, str]]) -> list[str]:
    return sorted(f"{method} {path}" for method, path in ops)


def _iter_routes(routes, prefix: str = "", _stack: frozenset[int] = frozenset()):
    """Recursively yield (full_path, route) including FastAPI 0.168+ _IncludedRouter wrappers."""
    for route in routes:
        rid = id(route)
        if rid in _stack:
            continue
        next_stack = _stack | {rid}

        original_router = getattr(route, "original_router", None)
        if original_router is not None and hasattr(original_router, "routes"):
            ctx = getattr(route, "include_context", None)
            ctx_prefix = getattr(ctx, "prefix", "") if ctx is not None else ""
            wrapper_prefix = ctx_prefix or getattr(route, "path", "") or ""
            next_prefix = _join_route_prefix(prefix, wrapper_prefix)
            yield from _iter_routes(original_router.routes, next_prefix, next_stack)
            continue

        nested_routes = getattr(route, "routes", None)
        if nested_routes is not None and not getattr(route, "methods", None):
            next_prefix = _join_route_prefix(prefix, getattr(route, "path", "") or "")
            yield from _iter_routes(nested_routes, next_prefix, next_stack)
            continue

        full_path = _join_route_prefix(prefix, getattr(route, "path", "") or "")
        yield full_path, route


def _materialize_path(path: str) -> str:
    return (
        path.replace("{event_id}", "EVT-1")
        .replace("{rule_id}", "RULE-1")
        .replace("{ip}", "203.0.113.10")
        .replace("{fim_id}", "1")
        .replace("{vuln_id}", "1")
        .replace("{username}", "alice")
    )


def _make_fake_request(
    method: str = "GET",
    path: str = "/api/v1/health",
    *,
    host: str = "127.0.0.1",
    headers: dict[str, str] | None = None,
    app_obj=None,
):
    req = MagicMock()
    req.method = method
    req.url = types.SimpleNamespace(path=path, query="")
    req.client = MagicMock(host=host)
    req.headers = headers or {}
    req.app = app_obj if app_obj is not None else app_main.app
    req.state = types.SimpleNamespace(raw_body_sha256=hashlib.sha256(b"").hexdigest())
    req.body = AsyncMock(return_value=b"")
    return req


def _make_mock_db():
    db = MagicMock()
    db.get = AsyncMock(return_value=None)
    db.add = MagicMock()
    db.delete = AsyncMock()
    db.commit = AsyncMock()
    db.refresh = AsyncMock()
    db.execute = AsyncMock(return_value=_ScalarList([]))
    return db


class RouterSmokeTests(BaseSecurityTestCase):
    def test_recursive_route_iterator_handles_included_routers_and_prefixes(self) -> None:
        """Verify _iter_routes unwraps multi-level FastAPI _IncludedRouter objects without double-prefixing."""
        leaf_a = types.SimpleNamespace(path="/items", methods={"GET"}, include_in_schema=True)
        leaf_b = types.SimpleNamespace(path="/api/v1/already-prefixed", methods={"POST"}, include_in_schema=True)
        leaf_ws = types.SimpleNamespace(path="/ws/alerts", methods=None, include_in_schema=False)

        inner_router = types.SimpleNamespace(routes=[leaf_a, leaf_ws])
        inner_included = types.SimpleNamespace(
            original_router=inner_router,
            include_context=types.SimpleNamespace(prefix="/sub"),
            path="",
        )
        outer_router = types.SimpleNamespace(routes=[inner_included, leaf_b])
        outer_included = types.SimpleNamespace(
            original_router=outer_router,
            include_context=types.SimpleNamespace(prefix="/api/v1"),
            path="",
        )
        direct_health = types.SimpleNamespace(path="/api/v1/health", methods={"GET"}, include_in_schema=True)

        discovered = [(p, sorted(r.methods) if r.methods else ["WS"]) for p, r in _iter_routes([direct_health, outer_included])]
        self.assertEqual(
            discovered,
            [
                ("/api/v1/health", ["GET"]),
                ("/api/v1/sub/items", ["GET"]),
                ("/api/v1/sub/ws/alerts", ["WS"]),
                ("/api/v1/already-prefixed", ["POST"]),
            ],
        )

    async def test_all_registered_routes_and_handlers_have_no_name_errors(self) -> None:
        """Recursively walk every HTTP route, cross-check OpenAPI, and enforce admin/viewer/anonymous matrix."""
        import httpx
        from fastapi import FastAPI as RealFastAPI

        if not isinstance(app_main.app, RealFastAPI) or not hasattr(httpx, "ASGITransport"):
            self.fail(
                "Real fastapi.FastAPI and httpx.ASGITransport are required for full ASGI route smoke testing; "
                "refusing to fall back to a weaker partial check."
            )

        from app.core.db import get_db

        db = _make_mock_db()
        fake_session_factory, _ = make_hermetic_db_session_factory(db)
        fake_redis = make_hermetic_redis_mock()

        async def _override_db():
            yield db

        admin_token = create_bearer_token("smoke-admin", settings.soc_token_secret, role="admin")
        viewer_token = create_bearer_token("smoke-viewer", settings.soc_token_secret, role="viewer")
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

        app_main.app.dependency_overrides[get_db] = _override_db
        old_redis = app_runtime.redis_client
        app_runtime.redis_client = fake_redis

        # Ensure built HttpSecurityCollectorMiddleware instances also use fake_redis
        mw_redis_backups: list[tuple[object, object]] = []
        mw_cur = getattr(app_main.app, "middleware_stack", None)
        seen_mw: set[int] = set()
        while mw_cur is not None and id(mw_cur) not in seen_mw:
            seen_mw.add(id(mw_cur))
            if hasattr(mw_cur, "redis"):
                mw_redis_backups.append((mw_cur, mw_cur.redis))
                mw_cur.redis = fake_redis
            mw_cur = getattr(mw_cur, "app", None)

        discovered_http: set[tuple[str, str]] = set()
        hidden_from_schema: set[tuple[str, str]] = set()
        tested_routes: list[str] = []
        skipped_routes: list[tuple[str, str]] = []

        import contextlib as _contextlib

        stack = _contextlib.ExitStack()
        try:
            stack.enter_context(patch("app.core.db.AsyncSessionLocal", fake_session_factory))
            stack.enter_context(patch("app.runtime.AsyncSessionLocal", fake_session_factory))
            stack.enter_context(patch("app.main.AsyncSessionLocal", fake_session_factory))
            stack.enter_context(patch("app.middleware.http_collector.AsyncSessionLocal", fake_session_factory))
            stack.enter_context(patch("app.enforcer.firewall.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=True)))
            transport = httpx.ASGITransport(app=app_main.app, raise_app_exceptions=True)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                for path, route in _iter_routes(app_main.app.routes):
                    methods = getattr(route, "methods", None)
                    if not methods:
                        label = path or type(route).__name__
                        skipped_routes.append((f"WS/NON-HTTP {label}", "non-HTTP route"))
                        continue
                    if path in SCHEMA_DOCS_PATHS:
                        skipped_routes.append((path, "schema/docs route"))
                        continue

                    http_methods = sorted(m for m in methods if m in SUPPORTED_HTTP_METHODS)
                    test_path = _materialize_path(path)
                    for method in http_methods:
                        op = (method, path)
                        discovered_http.add(op)
                        if not getattr(route, "include_in_schema", True):
                            hidden_from_schema.add(op)

                        kwargs: dict = {"headers": admin_headers}
                        if method in ("POST", "PUT", "PATCH"):
                            kwargs["json"] = {}
                        resp_admin = await client.request(method, test_path, **kwargs)
                        self.assertNotEqual(
                            resp_admin.status_code,
                            500,
                            f"Admin request {method} {path} returned HTTP 500: {resp_admin.text}",
                        )

                        # Anonymous request on every non-public route must be denied with 401/403 (never 500/200).
                        if op not in PUBLIC_ROUTES:
                            anon_kwargs: dict = {"json": {}} if method in ("POST", "PUT", "PATCH") else {}
                            resp_anon = await client.request(method, test_path, **anon_kwargs)
                            self.assertIn(
                                resp_anon.status_code,
                                (401, 403),
                                f"Unauthenticated {method} {path} returned {resp_anon.status_code}: {resp_anon.text}",
                            )

                        # Viewer token on analyst/admin/fim-or-admin routes must be denied with 401/403.
                        if op in (ANALYST_ROUTES | ADMIN_ROUTES | FIM_OR_ADMIN_ROUTES):
                            v_kwargs: dict = {"headers": viewer_headers}
                            if method in ("POST", "PUT", "PATCH"):
                                v_kwargs["json"] = {}
                            resp_viewer = await client.request(method, test_path, **v_kwargs)
                            self.assertIn(
                                resp_viewer.status_code,
                                (401, 403),
                                f"Viewer {method} {path} returned {resp_viewer.status_code}: {resp_viewer.text}",
                            )

                        tested_routes.append(f"{method} {path}")

            # Cross-check discovered HTTP routes against app.openapi()["paths"].
            openapi_ops: set[tuple[str, str]] = set()
            for o_path, o_item in app_main.app.openapi().get("paths", {}).items():
                if o_path in SCHEMA_DOCS_PATHS:
                    continue
                for o_method in o_item.keys():
                    upper = o_method.upper()
                    if upper in SUPPORTED_HTTP_METHODS:
                        openapi_ops.add((upper, o_path))

            missing_in_discovery = openapi_ops - (discovered_http - hidden_from_schema)
            extra_in_discovery = (discovered_http - hidden_from_schema) - openapi_ops
            self.assertEqual(
                discovered_http - hidden_from_schema,
                openapi_ops,
                (
                    "Mismatch between recursively discovered HTTP routes and OpenAPI schema paths "
                    f"(missing={_format_ops(missing_in_discovery)}, extra={_format_ops(extra_in_discovery)})"
                ),
            )
            unclassified = discovered_http - ALL_CLASSIFIED_HTTP_ROUTES
            self.assertEqual(
                unclassified,
                set(),
                f"Unclassified HTTP routes missing from explicit RBAC allowlist: {_format_ops(unclassified)}",
            )
        finally:
            stack.close()
            app_main.app.dependency_overrides.clear()
            app_runtime.redis_client = old_redis
            for mw_obj, old_mw_redis in mw_redis_backups:
                mw_obj.redis = old_mw_redis

        if skipped_routes:
            print("Skipped routes:", skipped_routes)
        self.assertGreaterEqual(
            len(tested_routes),
            25,
            f"Expected >= 25 HTTP routes smoke-tested, got {len(tested_routes)} (skipped={skipped_routes})",
        )

    async def test_redis_error_fallbacks_do_not_raise_name_error(self) -> None:
        broken_redis = MagicMock()
        broken_redis.publish = AsyncMock(side_effect=redis.RedisError("redis publish down"))
        broken_redis.setex = AsyncMock(side_effect=redis.RedisError("redis setex down"))
        broken_redis.eval = AsyncMock(side_effect=redis.RedisError("redis eval down"))
        broken_redis.sadd = AsyncMock(side_effect=redis.RedisError("redis sadd down"))
        broken_redis.srem = AsyncMock(side_effect=redis.RedisError("redis srem down"))
        broken_redis.delete = AsyncMock(side_effect=redis.RedisError("redis delete down"))

        old_redis = app_runtime.redis_client
        app_runtime.redis_client = broken_redis
        db = _make_mock_db()
        admin = {"sub": "admin", "role": "admin"}
        req = _make_fake_request("POST", "/api/v1/ingest")

        try:
            # 1. auth.create_ws_ticket falls back to ws_tickets_fallback
            ticket_res = await auth.create_ws_ticket(_user=admin)
            self.assertIn("ticket", ticket_res)
            self.assertIn(ticket_res["ticket"], app_deps.ws_tickets_fallback)

            # 2. ws._consume_ws_ticket falls back to ws_tickets_fallback
            consumed = await ws._consume_ws_ticket(ticket_res["ticket"])
            self.assertTrue(consumed)
            consumed_again = await ws._consume_ws_ticket(ticket_res["ticket"])
            self.assertFalse(consumed_again)

            # 3. alerts.ingest_log catches redis.RedisError on publish
            fake_finding = MagicMock()
            fake_finding.event_code = "EVT-SMK"
            fake_finding.should_auto_block = False
            fake_finding.to_dict = MagicMock(return_value={"event_code": "EVT-SMK"})
            with (
                patch("app.routers.alerts.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=True)),
                patch("app.routers.alerts.DetectionEngine.inspect_request", AsyncMock(return_value=fake_finding)),
            ):
                ingest_res = await alerts.ingest_log(
                    app_deps.IngestRequest(method="GET", endpoint="/x", payload="UNION SELECT 1"),
                    request=req,
                    db=db,
                    _admin=admin,
                )
            self.assertTrue(ingest_res["detected"])

            # 4. fim._publish_fim_sync catches redis.RedisError on publish and updates baselines dict
            local_baselines: dict[str, str] = {}
            await app_deps._publish_fim_sync("/tmp/test_fim.cfg", "a" * 64, baselines=local_baselines)
            self.assertEqual(local_baselines["/tmp/test_fim.cfg"], "a" * 64)

            # 5. fim.ingest_fim_alert catches redis.RedisError on publish
            with tempfile.TemporaryDirectory() as tmpdir:
                f_path = os.path.join(tmpdir, "cfg.ini")
                with open(f_path, "w", encoding="utf-8") as fh:
                    fh.write("k=v")
                old_roots = settings.fim_watch_paths
                settings.fim_watch_paths = [tmpdir]
                try:
                    db.execute = AsyncMock(return_value=_ScalarList([]))
                    with patch("app.routers.fim._enforce_fim_alert_rate_limit", AsyncMock()):
                        fim_res = await fim.ingest_fim_alert(
                            app_deps.FimAlertRequest(path=f_path, status="Modified"),
                            db=db,
                            _auth="admin",
                        )
                    self.assertTrue(fim_res["ok"])
                finally:
                    settings.fim_watch_paths = old_roots

            # 6. firewall.add_whitelist and remove_whitelist catch redis.RedisError
            with patch("app.routers.firewall.FirewallEnforcer.unblock_ip", AsyncMock(return_value=(True, "ok", ""))):
                wl_add = await firewall.add_whitelist(
                    app_deps.WhitelistRequest(ip="203.0.113.55", label="smoke"),
                    request=req,
                    db=db,
                    _admin=admin,
                )
            self.assertTrue(wl_add["ok"])
            wl_rem = await firewall.remove_whitelist("203.0.113.55", request=req, db=db, _admin=admin)
            self.assertTrue(wl_rem["ok"])
        finally:
            app_runtime.redis_client = old_redis

    async def test_logout_revokes_bearer_token_jti(self) -> None:
        token = create_bearer_token("analyst-logout", settings.soc_token_secret, role="analyst")
        claims = verify_bearer_token(token, settings.soc_token_secret)
        self.assertIsNotNone(claims)
        assert claims is not None
        jti = str(claims["jti"])

        db = _make_mock_db()
        req = _make_fake_request("POST", "/api/v1/auth/logout")
        fake_redis = MagicMock()
        fake_redis.setex = AsyncMock(return_value=True)
        fake_redis.exists = AsyncMock(return_value=0)
        old_redis = app_runtime.redis_client
        app_runtime.redis_client = fake_redis
        try:
            res = await auth.auth_logout(
                authorization=f"Bearer {token}",
                request=req,
                db=db,
                user=claims,
            )
            self.assertTrue(res["ok"])
            self.assertGreater(app_deps.revoked_tokens_fallback.get(jti, 0.0), time.time())
            self.assertTrue(await app_deps._is_token_revoked(jti))

            dep = app_deps.require_viewer_auth
            with self.assertRaises(HTTPException) as ctx:
                await dep(
                    request=req,
                    authorization=f"Bearer {token}",
                    x_service_token=None,
                    x_bff_key_id=None,
                    x_bff_timestamp=None,
                    x_bff_nonce=None,
                    x_bff_signature=None,
                    x_acting_user=None,
                    x_acting_role=None,
                    db=db,
                )
            self.assertEqual(ctx.exception.status_code, 401)
        finally:
            app_runtime.redis_client = old_redis

    async def test_ws_alerts_valid_invalid_and_production_https_enforcement(self) -> None:
        old_env = settings.app_env
        old_req_https = settings.require_https_in_production
        old_proxies = list(settings.trusted_proxies)
        settings.app_env = "production"
        settings.require_https_in_production = True
        settings.trusted_proxies = ["172.28.0.13/32"]
        try:
            # 1. Missing x-forwarded-proto over http -> close 1008
            ws_insecure = MagicMock()
            ws_insecure.client = MagicMock(host="172.28.0.13")
            ws_insecure.url = types.SimpleNamespace(scheme="ws")
            ws_insecure.headers = {}
            ws_insecure.close = AsyncMock()
            ws_insecure.accept = AsyncMock()
            await ws.websocket_alerts(ws_insecure, ticket="t1")
            ws_insecure.close.assert_awaited_once()
            self.assertEqual(ws_insecure.close.call_args.kwargs["code"], 1008)
            ws_insecure.accept.assert_not_awaited()

            # 2. Trusted proxy + x-forwarded-proto=https + invalid/expired ticket -> close 1008
            ws_invalid = MagicMock()
            ws_invalid.client = MagicMock(host="172.28.0.13")
            ws_invalid.url = types.SimpleNamespace(scheme="ws")
            ws_invalid.headers = {"x-forwarded-proto": "https"}
            ws_invalid.close = AsyncMock()
            ws_invalid.accept = AsyncMock()
            with patch("app.routers.ws._consume_ws_ticket", AsyncMock(return_value=False)) as consume_mock:
                await ws.websocket_alerts(ws_invalid, ticket="expired-ticket")
            consume_mock.assert_awaited_once_with("expired-ticket")
            ws_invalid.close.assert_awaited_once()
            self.assertEqual(ws_invalid.close.call_args.kwargs["code"], 1008)
            self.assertEqual(ws_invalid.close.call_args.kwargs["reason"], "Unauthorized WebSocket ticket")
            ws_invalid.accept.assert_not_awaited()

            # 3. Trusted proxy + x-forwarded-proto=https + valid ticket -> accepted, tracked, then discarded on disconnect
            ws_valid = MagicMock()
            ws_valid.client = MagicMock(host="172.28.0.13")
            ws_valid.url = types.SimpleNamespace(scheme="ws")
            ws_valid.headers = {"x-forwarded-proto": "https"}
            ws_valid.close = AsyncMock()
            ws_valid.accept = AsyncMock()
            ws_valid.receive_text = AsyncMock(side_effect=WebSocketDisconnect())
            with patch("app.routers.ws._consume_ws_ticket", AsyncMock(return_value=True)) as valid_mock:
                await ws.websocket_alerts(ws_valid, ticket="valid-one-time")
            valid_mock.assert_awaited_once_with("valid-one-time")
            ws_valid.accept.assert_awaited_once()
            ws_valid.close.assert_not_awaited()
            self.assertNotIn(ws_valid, app_deps.active_websockets)
        finally:
            settings.app_env = old_env
            settings.require_https_in_production = old_req_https
            settings.trusted_proxies = old_proxies

    async def test_fim_scan_returns_ok_true(self) -> None:
        db = _make_mock_db()
        req = _make_fake_request("POST", "/api/v1/fim/scan")
        req.app.state.fim_baselines = {"/etc/test": "abc"}
        with patch("app.routers.fim.scan_fim_baselines_now", AsyncMock(return_value={"scanned": 3, "alerts": 1})) as scan_mock:
            res = await fim.scan_fim_files(request=req, db=db, _admin={"sub": "analyst", "role": "analyst"})
        self.assertEqual(res, {"ok": True, "scanned": 3, "alerts": 1})
        scan_mock.assert_awaited_once()
        self.assertIs(scan_mock.call_args.args[1], req.app.state.fim_baselines)
        self.assertIs(scan_mock.call_args.args[2], app_runtime.redis_client)
