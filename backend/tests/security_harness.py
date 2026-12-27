import asyncio
import contextlib
import importlib
import json
import logging
import os
import pathlib
import sys
import tempfile
import time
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
            import re as _re
            import typing as _typing

            pydantic_mod = types.ModuleType("pydantic")

            class _FieldInfo:
                def __init__(self, default=..., **kwargs):
                    self.default = default
                    self.default_factory = kwargs.get("default_factory")
                    self.min_length = kwargs.get("min_length")
                    self.max_length = kwargs.get("max_length")
                    self.ge = kwargs.get("ge")
                    self.le = kwargs.get("le")
                    self.pattern = kwargs.get("pattern")

            def _Field(default=..., **kwargs):
                return _FieldInfo(default=default, **kwargs)

            def _field_validator(*field_names, **kwargs):
                mode = kwargs.get("mode", "after")
                def _decorator(fn):
                    raw_fn = fn.__func__ if isinstance(fn, classmethod) else fn
                    raw_fn.__validator_fields__ = field_names
                    raw_fn.__validator_mode__ = mode
                    return classmethod(raw_fn)
                return _decorator

            class _ValidationInfo:
                def __init__(self, data=None, field_name=""):
                    self.data = data or {}
                    self.field_name = field_name

            def _run_validators(cls, instance, mode_filter=None):
                import inspect as _inspect
                for _attr_name, attr_val in cls.__dict__.items():
                    fn = attr_val.__func__ if isinstance(attr_val, classmethod) else attr_val
                    vfields = getattr(fn, "__validator_fields__", None)
                    vmode = getattr(fn, "__validator_mode__", "after")
                    if not vfields or (mode_filter and vmode != mode_filter):
                        continue
                    sig = _inspect.signature(fn)
                    takes_info = len(sig.parameters) >= 3
                    for vf in vfields:
                        if hasattr(instance, vf):
                            cur_val = getattr(instance, vf)
                            if takes_info:
                                info = _ValidationInfo(data=dict(instance.__dict__), field_name=vf)
                                setattr(instance, vf, fn(cls, cur_val, info))
                            else:
                                setattr(instance, vf, fn(cls, cur_val))

            class _FakeBaseModel:
                def __init__(self, **kwargs):
                    annotations = _typing.get_type_hints(type(self)) if hasattr(type(self), "__annotations__") else {}
                    for field_name, ann in annotations.items():
                        raw_attr = type(self).__dict__.get(field_name, ...)
                        if isinstance(raw_attr, _FieldInfo):
                            finfo = raw_attr
                            has_default = finfo.default is not ... or finfo.default_factory is not None
                            default_val = finfo.default_factory() if finfo.default_factory else finfo.default
                        else:
                            finfo = None
                            has_default = field_name in type(self).__dict__
                            default_val = raw_attr

                        if field_name in kwargs:
                            val = kwargs[field_name]
                        elif has_default:
                            val = default_val
                        else:
                            raise ValueError(f"Missing required field: {field_name}")

                        origin = _typing.get_origin(ann)
                        if origin is _typing.Literal:
                            allowed = _typing.get_args(ann)
                            if val not in allowed:
                                raise ValueError(f"{field_name} must be one of {allowed}, got {val!r}")

                        if finfo is not None and val is not None:
                            if isinstance(val, str):
                                if finfo.min_length is not None and len(val) < finfo.min_length:
                                    raise ValueError(f"{field_name} shorter than min_length={finfo.min_length}")
                                if finfo.max_length is not None and len(val) > finfo.max_length:
                                    raise ValueError(f"{field_name} longer than max_length={finfo.max_length}")
                                if finfo.pattern is not None and not _re.fullmatch(finfo.pattern, val):
                                    raise ValueError(f"{field_name} does not match pattern {finfo.pattern}")
                            if isinstance(val, (int, float)) and not isinstance(val, bool):
                                if finfo.ge is not None and val < finfo.ge:
                                    raise ValueError(f"{field_name} < ge={finfo.ge}")
                                if finfo.le is not None and val > finfo.le:
                                    raise ValueError(f"{field_name} > le={finfo.le}")

                        setattr(self, field_name, val)

                    _run_validators(type(self), self, "before")
                    _run_validators(type(self), self, "after")

            pydantic_mod.Field = _Field
            pydantic_mod.ValidationInfo = _ValidationInfo
            pydantic_mod.field_validator = _field_validator
            pydantic_mod.BaseModel = _FakeBaseModel
            pydantic_mod._run_validators = _run_validators
            sys.modules["pydantic"] = pydantic_mod

    if "pydantic_settings" not in sys.modules:
        try:
            importlib.import_module("pydantic_settings")
        except ModuleNotFoundError:
            ps_mod = types.ModuleType("pydantic_settings")

            class BaseSettings:
                def __init__(self, **overrides):
                    self.model_fields_set: set[str] = set()
                    pydantic_mod_ref = sys.modules["pydantic"]
                    field_info_cls = type(pydantic_mod_ref.Field(default=""))
                    for name, val in type(self).__dict__.items():
                        if name.startswith("_") or callable(val) or name in ("Config", "model_config"):
                            continue
                        default_val = val.default if isinstance(val, field_info_cls) else val
                        env_name = name.upper()
                        if env_name in os.environ:
                            self.model_fields_set.add(env_name)
                            raw = os.environ[env_name]
                            if isinstance(default_val, bool):
                                setattr(self, name, raw.lower() in ("1", "true", "yes"))
                            elif isinstance(default_val, int):
                                setattr(self, name, int(raw))
                            else:
                                setattr(self, name, raw)
                        else:
                            setattr(self, name, list(default_val) if isinstance(default_val, list) else default_val)
                    for k, v in overrides.items():
                        self.model_fields_set.add(k.upper())
                        setattr(self, k, v)
                    run_fn = getattr(pydantic_mod_ref, "_run_validators", None)
                    if run_fn:
                        run_fn(type(self), self, "before")
                        run_fn(type(self), self, "after")
                    post_init = getattr(self, "model_post_init", None)
                    if callable(post_init):
                        post_init(None)

            ps_mod.BaseSettings = BaseSettings
            ps_mod.SettingsConfigDict = lambda **kwargs: dict(kwargs)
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

                def __gt__(self, other):
                    return ("gt", other)

                def __ge__(self, other):
                    return ("ge", other)

                def __ne__(self, other):
                    return ("ne", other)

                def in_(self, other):
                    return ("in", other)

                def is_(self, other):
                    return ("is", other)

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
                def __init__(self, *entities):
                    self.entities = entities
                    self.where_clauses = []
                    self.for_update = False

                def where(self, *args):
                    self.where_clauses.extend(args)
                    return self

                def with_for_update(self, *args, **kwargs):
                    self.for_update = True
                    return self

                def order_by(self, *args):
                    return self

                def limit(self, *args):
                    return self

                def offset(self, *args):
                    return self

            class DeclarativeBase(_FakeModel):
                metadata = MagicMock()

            sa.Boolean = sa.DateTime = sa.Float = sa.Integer = sa.String = sa.Text = lambda *a, **kw: None
            sa.Index = lambda name, *cols, **kw: types.SimpleNamespace(name=name, columns=cols)
            sa.desc = lambda x: x
            sa.or_ = lambda *args: ("or", args)
            sa.func = MagicMock()
            sa.inspect = lambda *a, **kw: MagicMock()
            sa.select = lambda *a, **kw: _FakeSelect(*a)
            sa.delete = lambda *a, **kw: _FakeSelect(*a)
            sa.text = lambda x: x
            sa_orm.DeclarativeBase = DeclarativeBase
            sa_orm.Mapped = dict
            sa_orm.mapped_column = lambda *a, **kw: _FakeCol(*a, **kw)
            sa_async.AsyncSession = object
            sa_async.async_sessionmaker = lambda *a, **kw: MagicMock()
            sa_async.create_async_engine = lambda *a, **kw: MagicMock()

            sa_engine = types.ModuleType("sqlalchemy.engine")

            class _CursorResult:
                rowcount: int = 0

                def __class_getitem__(cls, item):
                    return cls

            sa_engine.CursorResult = _CursorResult

            sys.modules["sqlalchemy"] = sa
            sys.modules["sqlalchemy.engine"] = sa_engine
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
            wd_obs_api = types.ModuleType("watchdog.observers.api")

            class FileSystemEventHandler:
                pass

            class BaseObserver:
                def schedule(self, *args, **kwargs):
                    pass

                def start(self):
                    pass

                def stop(self):
                    pass

                def join(self, timeout=None):
                    pass

            class Observer(BaseObserver):
                pass

            wd_events.FileSystemEvent = object
            wd_events.FileSystemEventHandler = FileSystemEventHandler
            wd_obs_api.BaseObserver = BaseObserver
            wd_obs.Observer = Observer
            sys.modules["watchdog"] = wd
            sys.modules["watchdog.events"] = wd_events
            sys.modules["watchdog.observers"] = wd_obs
            sys.modules["watchdog.observers.api"] = wd_obs_api

    if "httpx" not in sys.modules:
        try:
            importlib.import_module("httpx")
        except ModuleNotFoundError:
            hx = types.ModuleType("httpx")
            hx.HTTPError = Exception
            hx.TimeoutException = TimeoutError
            hx.post = MagicMock()

            class _FakeClient:
                def __init__(self, *args, **kwargs):
                    self.follow_redirects = kwargs.get("follow_redirects", False)
                    self.timeout = kwargs.get("timeout", 5.0)

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

                def post(self, *args, **kwargs):
                    return types.SimpleNamespace(status_code=200)

            class _FakeAsyncClient:
                def __init__(self, *args, **kwargs):
                    self.follow_redirects = kwargs.get("follow_redirects", False)
                    self.timeout = kwargs.get("timeout", 5.0)

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *exc):
                    return False

                async def post(self, *args, **kwargs):
                    return types.SimpleNamespace(status_code=200)

            hx.Client = _FakeClient
            hx.AsyncClient = _FakeAsyncClient
            sys.modules["httpx"] = hx

    if "cryptography" not in sys.modules:
        try:
            importlib.import_module("cryptography.fernet")
        except ModuleNotFoundError:
            import base64 as _base64
            import hashlib as _hashlib
            import hmac as _hmac
            import secrets as _secrets

            crypto_mod = types.ModuleType("cryptography")
            fernet_mod = types.ModuleType("cryptography.fernet")

            class InvalidToken(Exception):
                pass

            class Fernet:
                def __init__(self, key):
                    raw_key = key.encode("ascii") if isinstance(key, str) else bytes(key)
                    try:
                        decoded = _base64.urlsafe_b64decode(raw_key)
                    except Exception as exc:
                        raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.") from exc
                    if len(decoded) != 32:
                        raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.")
                    self._enc_key = decoded[:16]
                    self._hmac_key = decoded[16:]

                @classmethod
                def generate_key(cls):
                    return _base64.urlsafe_b64encode(_secrets.token_bytes(32))

                def encrypt(self, data: bytes) -> bytes:
                    iv = _secrets.token_bytes(16)
                    keystream = _hashlib.pbkdf2_hmac("sha256", self._enc_key, iv, 1, dklen=max(1, len(data)))
                    ct = bytes(b ^ keystream[i] for i, b in enumerate(data))
                    sig = _hmac.new(self._hmac_key, iv + ct, _hashlib.sha256).digest()
                    return b"gAAAAA" + _base64.urlsafe_b64encode(iv + sig + ct)

                def decrypt(self, token: bytes) -> bytes:
                    raw = token.encode("utf-8") if isinstance(token, str) else bytes(token)
                    if not raw.startswith(b"gAAAAA"):
                        raise InvalidToken("Invalid Fernet header")
                    try:
                        blob = _base64.urlsafe_b64decode(raw[6:])
                    except Exception as exc:
                        raise InvalidToken("Invalid Fernet encoding") from exc
                    if len(blob) < 48:
                        raise InvalidToken("Truncated Fernet token")
                    iv, sig, ct = blob[:16], blob[16:48], blob[48:]
                    expected_sig = _hmac.new(self._hmac_key, iv + ct, _hashlib.sha256).digest()
                    if not _hmac.compare_digest(sig, expected_sig):
                        raise InvalidToken("HMAC mismatch")
                    keystream = _hashlib.pbkdf2_hmac("sha256", self._enc_key, iv, 1, dklen=max(1, len(ct)))
                    return bytes(b ^ keystream[i] for i, b in enumerate(ct))

            class MultiFernet:
                def __init__(self, fernets):
                    self._fernets = list(fernets)

                def encrypt(self, data: bytes) -> bytes:
                    return self._fernets[0].encrypt(data)

                def decrypt(self, token: bytes) -> bytes:
                    for f in self._fernets:
                        try:
                            return f.decrypt(token)
                        except InvalidToken:
                            continue
                    raise InvalidToken("No matching Fernet key")

            fernet_mod.Fernet = Fernet
            fernet_mod.MultiFernet = MultiFernet
            fernet_mod.InvalidToken = InvalidToken
            crypto_mod.fernet = fernet_mod
            sys.modules["cryptography"] = crypto_mod
            sys.modules["cryptography.fernet"] = fernet_mod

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

            class PlainTextResponse:
                def __init__(self, content="", status_code=200, media_type="text/plain"):
                    self.body = content.encode("utf-8") if isinstance(content, str) else bytes(content)
                    self.status_code = status_code
                    self.media_type = media_type

            class BaseHTTPMiddleware:
                def __init__(self, app, **_kwargs):
                    self.app = app

            class _FakeFastAPI:
                def __init__(self, **kwargs):
                    self.state = types.SimpleNamespace()
                    self.routes = []
                    self.docs_url = kwargs.get("docs_url", "/docs")
                    self.redoc_url = kwargs.get("redoc_url", "/redoc")
                    self.openapi_url = kwargs.get("openapi_url", "/openapi.json")

                def add_middleware(self, *a, **kw):
                    pass

                def _reg(self, method, path):
                    def _dec(fn):
                        self.routes.append(types.SimpleNamespace(path=path, methods={method}, endpoint=fn))
                        return fn
                    return _dec

                def get(self, path="", *a, **kw):
                    return self._reg("GET", path)

                def post(self, path="", *a, **kw):
                    return self._reg("POST", path)

                def patch(self, path="", *a, **kw):
                    return self._reg("PATCH", path)

                def delete(self, path="", *a, **kw):
                    return self._reg("DELETE", path)

                def websocket(self, path="", *a, **kw):
                    return self._reg("WEBSOCKET", path)

                def include_router(self, router, *a, **kw):
                    self.routes.extend(getattr(router, "routes", []))

            class _FakeAPIRouter:
                def __init__(self, *a, **kw):
                    self.routes = []

                def _reg(self, method, path):
                    def _dec(fn):
                        self.routes.append(types.SimpleNamespace(path=path, methods={method}, endpoint=fn))
                        return fn
                    return _dec

                def get(self, path="", *a, **kw):
                    return self._reg("GET", path)

                def post(self, path="", *a, **kw):
                    return self._reg("POST", path)

                def patch(self, path="", *a, **kw):
                    return self._reg("PATCH", path)

                def delete(self, path="", *a, **kw):
                    return self._reg("DELETE", path)

                def websocket(self, path="", *a, **kw):
                    return self._reg("WEBSOCKET", path)

            fa.APIRouter = _FakeAPIRouter
            fa.Body = lambda default=None: default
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
            fa_resp.PlainTextResponse = PlainTextResponse
            star_base.BaseHTTPMiddleware = BaseHTTPMiddleware
            sys.modules["fastapi"] = fa
            sys.modules["fastapi.middleware"] = fa_mw
            sys.modules["fastapi.middleware.cors"] = fa_cors
            sys.modules["fastapi.responses"] = fa_resp
            sys.modules["starlette"] = star
            sys.modules["starlette.middleware"] = star_mw
            sys.modules["starlette.middleware.base"] = star_base


_install_missing_dependency_stubs()
os.environ.setdefault("APP_ENV", "development")

import redis.asyncio as redis  # noqa: E402
from fastapi import Header, HTTPException  # noqa: E402
import app.deps as app_deps  # noqa: E402
import app.main as app_main  # noqa: E402
import app.routers.auth as app_auth_router  # noqa: E402
from app.agent.fim_watcher import (  # noqa: E402
    IntegrityEventHandler,
    _discover_watched_files,
    compute_sha256,
    is_path_within_watch_roots,
    scan_fim_baselines_now,
    sync_fim_baselines_with_db,
)
from app.core.config import Settings, settings  # noqa: E402
from app.core import db as core_db  # noqa: E402
from app.core.db import (  # noqa: E402
    AttackEventModel,
    AuditLogModel,
    BlockedIpModel,
    DetectionRuleModel,
    FimBaselineModel,
    SystemFlagModel,
    UserAccountModel,
    VulnFindingModel,
    WhitelistIpModel,
)
from app.core.security import (  # noqa: E402
    _b64url_encode,
    _compute_totp_at,
    build_totp_uri,
    canonicalize_request_target,
    create_bearer_token,
    decrypt_totp_secret,
    decrypt_totp_secret_with_rotation,
    derive_bff_hmac_key,
    encrypt_totp_secret,
    generate_totp_secret,
    hash_password,
    is_request_https,
    redact_sensitive_text,
    sign_bff_request,
    verify_bff_request_signature,
    verify_totp_code,
)
from app.tools.rotate_totp_key import rotate_all_totp_secrets  # noqa: E402
from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache  # noqa: E402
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



from conftest import reset_global_test_state  # noqa: E402


class BaseSecurityTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        reset_global_test_state()

    def tearDown(self) -> None:
        reset_global_test_state()

    @staticmethod
    async def _call_asgi(mw, scope, body_chunks=None):
        chunks = list(body_chunks or [b""])
        idx = 0

        async def receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        sent = []

        async def send(msg):
            sent.append(msg)

        await mw(scope, receive, send)
        status = next((m["status"] for m in sent if m["type"] == "http.response.start"), 500)
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, body


def make_hermetic_redis_mock() -> MagicMock:
    fake_redis = MagicMock()
    fake_redis.exists = AsyncMock(return_value=0)
    fake_redis.set = AsyncMock(return_value=True)
    fake_redis.setex = AsyncMock(return_value=True)
    fake_redis.get = AsyncMock(return_value=None)
    fake_redis.getdel = AsyncMock(return_value=None)
    fake_redis.delete = AsyncMock(return_value=1)
    fake_redis.incr = AsyncMock(return_value=1)
    fake_redis.expire = AsyncMock(return_value=True)
    fake_redis.zcount = AsyncMock(return_value=0)
    fake_redis.zremrangebyscore = AsyncMock(return_value=0)
    fake_redis.zadd = AsyncMock(return_value=1)
    fake_redis.zcard = AsyncMock(return_value=0)
    fake_redis.sismember = AsyncMock(return_value=False)
    fake_redis.sadd = AsyncMock(return_value=1)
    fake_redis.srem = AsyncMock(return_value=1)
    fake_redis.publish = AsyncMock(return_value=1)
    fake_redis.ping = AsyncMock(return_value=True)
    fake_redis.eval = AsyncMock(return_value=1)
    return fake_redis


def make_hermetic_db_session_factory(db_session: MagicMock | None = None):
    sess = db_session if db_session is not None else MagicMock()
    if db_session is None:
        sess.get = AsyncMock(return_value=None)
        sess.add = MagicMock()
        sess.delete = AsyncMock()
        sess.commit = AsyncMock()
        sess.rollback = AsyncMock()
        sess.refresh = AsyncMock()
        sess.execute = AsyncMock(return_value=_ScalarList([]))

    class _SessionCtx:
        async def __aenter__(self_inner):
            return sess

        async def __aexit__(self_inner, exc_type, exc, tb):
            return False

    return lambda: _SessionCtx(), sess


def stmt_has_for_update(stmt) -> bool:
    """Return True if a SELECT statement uses FOR UPDATE (SQLAlchemy 2.0 or _FakeQuery stub)."""
    return bool(getattr(stmt, "for_update", False)) or getattr(stmt, "_for_update_arg", None) is not None


def stmt_extract_eq_values(stmt) -> list:
    """Extract literal equality filter values from a SELECT statement (SQLAlchemy 2.0 or _FakeQuery stub)."""
    values: list = []
    for clause in getattr(stmt, "where_clauses", None) or []:
        if isinstance(clause, tuple) and len(clause) == 2 and clause[0] == "eq":
            values.append(clause[1])
    for crit in getattr(stmt, "_where_criteria", None) or []:
        right = getattr(crit, "right", None)
        if right is not None and hasattr(right, "value"):
            values.append(right.value)
            continue
        left = getattr(crit, "left", None)
        if left is not None and hasattr(left, "value"):
            values.append(left.value)
    return values


__all__ = [
    "AsyncMock",
    "AttackEventModel",
    "AuditLogModel",
    "BACKEND_ROOT",
    "BaseSecurityTestCase",
    "BlockedIpModel",
    "DetectionEngine",
    "DetectionRuleModel",
    "FimBaselineModel",
    "FirewallEnforcer",
    "HTTPException",
    "Header",
    "HttpLogInput",
    "HttpSecurityCollectorMiddleware",
    "IntegrityEventHandler",
    "MagicMock",
    "Settings",
    "SystemFlagModel",
    "UserAccountModel",
    "VulnFindingModel",
    "VulnReportItem",
    "VulnScanError",
    "WhitelistIpModel",
    "_ScalarList",
    "_b64url_encode",
    "_compute_totp_at",
    "_discover_watched_files",
    "_install_missing_dependency_stubs",
    "_parse_pip_audit_output",
    "app_auth_router",
    "app_deps",
    "app_main",
    "asyncio",
    "audit_python_dependencies_async",
    "build_totp_uri",
    "canonicalize_request_target",
    "compute_sha256",
    "contextlib",
    "core_db",
    "create_bearer_token",
    "datetime",
    "decrypt_totp_secret",
    "decrypt_totp_secret_with_rotation",
    "derive_bff_hmac_key",
    "encrypt_totp_secret",
    "generate_totp_secret",
    "hash_password",
    "invalidate_rules_cache",
    "is_control_plane_path",
    "is_path_within_watch_roots",
    "is_request_https",
    "json",
    "logging",
    "make_hermetic_db_session_factory",
    "make_hermetic_redis_mock",
    "os",
    "patch",
    "redact_sensitive_text",
    "redis",
    "reset_global_test_state",
    "rotate_all_totp_secrets",
    "scan_fim_baselines_now",
    "settings",
    "sign_bff_request",
    "stmt_extract_eq_values",
    "stmt_has_for_update",
    "sync_fim_baselines_with_db",
    "tempfile",
    "time",
    "timedelta",
    "timezone",
    "types",
    "verify_bff_request_signature",
    "verify_totp_code",
]
