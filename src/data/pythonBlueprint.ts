export interface PythonBlueprintFile {
  id: string;
  filename: string;
  title: string;
  summary: string;
  language: 'python' | 'yaml' | 'sql';
  code: string;
}

export const PYTHON_BLUEPRINT_FILES: PythonBlueprintFile[] = [
  {
    id: 'fastapi-main',
    filename: 'app/main.py',
    title: 'Giai đoạn 3 · FastAPI Gateway, WebSocket & Redis Pub/Sub',
    summary: 'Điểm vào chính ASGI kết nối Middleware thu thập, Detection Engine, Firewall Enforcer và phát cảnh báo tức thì qua WebSocket /ws/alerts.',
    language: 'python',
    code: `import asyncio
import json
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.fim_watcher import start_fim_observer
from app.core.config import settings
from app.core.db import get_db, init_db
from app.engine.detector import DetectionEngine, HttpLogInput
from app.engine.vuln_scanner import audit_python_dependencies
from app.enforcer.firewall import FirewallEnforcer
from app.middleware.http_collector import HttpSecurityCollectorMiddleware

redis_client = redis.from_url(settings.redis_url, decode_responses=True)
active_websockets: set[WebSocket] = set()


async def redis_alert_broadcaster() -> None:
    pubsub = redis_client.pubsub()
    await pubsub.subscribe("sentinel:alerts")
    async for message in pubsub.listen():
        if message.get("type") != "message":
            continue
        for ws in list(active_websockets):
            try:
                await ws.send_text(str(message["data"]))
            except Exception:
                active_websockets.discard(ws)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    broadcaster = asyncio.create_task(redis_alert_broadcaster())
    fim_observer = start_fim_observer(settings.fim_watch_paths, "http://127.0.0.1:8000/api/v1/fim-alert")
    try:
        yield
    finally:
        fim_observer.stop()
        broadcaster.cancel()
        await redis_client.close()


app = FastAPI(title="AppSec Sentinel Python Backend", lifespan=lifespan)
app.add_middleware(HttpSecurityCollectorMiddleware, redis_client=redis_client)`,
  },
  {
    id: 'http-collector',
    filename: 'app/middleware/http_collector.py',
    title: 'Giai đoạn 1 · ASGI Middleware Thu thập Request & Chặn O(1)',
    summary: 'Kiểm tra IP bị chặn tức thì trên Redis trước khi cho request đi qua, đồng thời đẩy URI/query/body vào DetectionEngine.',
    language: 'python',
    code: `import json
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.db import AsyncSessionLocal
from app.engine.detector import DetectionEngine, HttpLogInput
from app.enforcer.firewall import FirewallEnforcer


class HttpSecurityCollectorMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, redis_client):
        super().__init__(app)
        self.redis = redis_client

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path.startswith(("/api/v1/health", "/ws/", "/docs")):
            return await call_next(request)

        source_ip = (request.headers.get("x-forwarded-for") or request.client.host).split(",")[0].strip()
        if await self.redis.exists(f"sentinel:blocked:{source_ip}"):
            return JSONResponse(status_code=403, content={"detail": f"IP {source_ip} đã bị chặn bởi WAF."})

        body_text = (await request.body()).decode("utf-8", errors="ignore")[:2048]
        response = await call_next(request)

        async with AsyncSessionLocal() as db:
            detector = DetectionEngine(self.redis)
            finding = await detector.inspect_request(
                db=db,
                event=HttpLogInput(
                    source_ip=source_ip,
                    method=request.method,
                    endpoint=str(request.url.path),
                    payload=f"{request.url.query} {body_text}".strip(),
                    status_code=response.status_code,
                ),
            )
            if finding and finding.auto_blocked:
                await FirewallEnforcer(self.redis).block_ip(
                    db=db, ip=source_ip, reason=finding.rule_name, ttl_seconds=finding.ttl_minutes * 60
                )
                await self.redis.publish("sentinel:alerts", json.dumps(finding.to_dict()))
        return response`,
  },
  {
    id: 'detector-engine',
    filename: 'app/engine/detector.py',
    title: 'Giai đoạn 2 · Động cơ Phát hiện SQLi, XSS, Brute-force & DDoS',
    summary: 'Chuẩn hóa URL/HTML nhiều vòng chống né tránh chữ ký và dùng Redis ZSET Sliding Window đếm lưu lượng bất thường theo cửa sổ thời gian.',
    language: 'python',
    code: `import html
import re
import time
import urllib.parse
import uuid

SQLI_PATTERNS = [
    ("UNION SELECT", re.compile(r"\\bunion\\s+(all\\s+)?select\\b", re.I)),
    ("Boolean Tautology", re.compile(r"('\\s*or\\s+['\\"]?\\d+['\\"]?\\s*=\\s*['\\"]?\\d+)", re.I)),
    ("Stacked Query", re.compile(r"(;\\s*(drop|delete|update|insert)\\s+|--\\s*$)", re.I)),
    ("Time-Based Blind SQLi", re.compile(r"\\b(sleep|pg_sleep|waitfor\\s+delay)\\s*\\(", re.I)),
]

XSS_PATTERNS = [
    ("<script> tag", re.compile(r"<\\s*script\\b[^>]*>", re.I)),
    ("Inline Event Handler", re.compile(r"\\bon(error|load|mouseover|focus|click)\\s*=", re.I)),
    ("javascript: URI", re.compile(r"javascript\\s*:", re.I)),
]


class DetectionEngine:
    def __init__(self, redis_client):
        self.redis = redis_client

    @staticmethod
    def normalize_payload(raw_text: str) -> str:
        current = raw_text
        for _ in range(2):
            decoded = urllib.parse.unquote_plus(current)
            if decoded == current:
                break
            current = decoded
        return html.unescape(current)

    async def sliding_window_hit(self, key: str, window_seconds: int) -> int:
        now = time.time()
        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(key, 0, now - window_seconds)
        pipe.zadd(key, {f"{now}:{uuid.uuid4().hex[:8]}": now})
        pipe.zcard(key)
        pipe.expire(key, window_seconds + 5)
        _, _, count, _ = await pipe.execute()
        return int(count)`,
  },
  {
    id: 'vuln-scanner',
    filename: 'app/engine/vuln_scanner.py',
    title: 'Giai đoạn 2 · Trình Quét Lỗ hổng Phụ thuộc (pip-audit) & CORS',
    summary: 'Tự động gọi pip-audit kiểm tra CVE trong requirements.txt và rà soát cấu hình CORS wildcard của FastAPI.',
    language: 'python',
    code: `import json
import subprocess
from app.core.config import settings


def audit_python_dependencies(requirements_path: str = "requirements.txt") -> list[dict]:
    findings = []
    proc = subprocess.run(
        ["pip-audit", "-r", requirements_path, "--format", "json"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if proc.stdout:
        data = json.loads(proc.stdout)
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                findings.append({
                    "cve_id": vuln.get("id"),
                    "component": f"{dep['name']}=={dep['version']}",
                    "title": vuln.get("description", "")[:240],
                    "remediation": f"Nâng cấp lên {', '.join(vuln.get('fix_versions') or ['bản mới nhất'])}",
                })
    if "*" in settings.cors_allowed_origins:
        findings.append({
            "cve_id": "CWE-942",
            "component": "FastAPI CORSMiddleware",
            "title": "CORS cho phép wildcard (*)",
            "remediation": "Giới hạn cors_allowed_origins theo tên miền hợp lệ.",
        })
    return findings`,
  },
  {
    id: 'fim-watchdog',
    filename: 'app/agent/fim_watcher.py',
    title: 'Giai đoạn 1 · FIM Watchdog & Kiểm tra SHA-256 Toàn vẹn Tệp',
    summary: 'Daemon Python sử dụng thư viện watchdog theo dõi thay đổi/xóa tệp cấu hình và đối chiếu mã băm SHA-256 với baseline PostgreSQL.',
    language: 'python',
    code: `import hashlib
import os
import httpx
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


class IntegrityEventHandler(FileSystemEventHandler):
    def __init__(self, baselines: dict[str, str], ingest_url: str):
        self.baselines = baselines
        self.ingest_url = ingest_url

    def on_modified(self, event) -> None:
        if event.is_directory or event.src_path not in self.baselines:
            return
        current_hash = compute_sha256(event.src_path)
        if current_hash != self.baselines[event.src_path]:
            httpx.post(self.ingest_url, json={
                "path": event.src_path,
                "baseline_sha256": self.baselines[event.src_path],
                "current_sha256": current_hash,
                "status": "Modified",
            }, timeout=3.0)`,
  },
  {
    id: 'firewall-enforcer',
    filename: 'app/enforcer/firewall.py',
    title: 'Giai đoạn 3 · Firewall / WAF Enforcer với Whitelist & TTL',
    summary: 'Kiểm tra tính hợp lệ của IP và Whitelist chống tự khóa, lưu TTL trên Redis, ghi blocked_ips.conf cho Nginx và hỗ trợ iptables.',
    language: 'python',
    code: `import ipaddress
import subprocess
from app.core.config import settings


class FirewallEnforcer:
    def __init__(self, redis_client):
        self.redis = redis_client

    async def block_ip(self, db, ip: str, reason: str, ttl_seconds: int = 3600):
        clean_ip = str(ipaddress.ip_address(ip.strip()))
        if await self.redis.sismember("sentinel:whitelist", clean_ip):
            return False, f"IP {clean_ip} thuộc Whitelist nên được miễn trừ."

        await self.redis.setex(f"sentinel:blocked:{clean_ip}", ttl_seconds, reason)
        await self.sync_nginx_denylist()
        if settings.enable_iptables:
            subprocess.run(["iptables", "-I", "INPUT", "1", "-s", clean_ip, "-j", "DROP"], check=False)
        return True, None

    async def sync_nginx_denylist(self) -> None:
        keys = [k async for k in self.redis.scan_iter("sentinel:blocked:*")]
        ips = sorted(k.split("sentinel:blocked:")[-1] for k in keys)
        with open(settings.nginx_blocklist_path, "w", encoding="utf-8") as handle:
            handle.write("\\n".join(f"deny {ip};" for ip in ips) + "\\n")
        subprocess.run(["nginx", "-s", "reload"], check=False)`,
  },
  {
    id: 'postgres-db',
    filename: 'app/core/db.py',
    title: 'Giai đoạn 1 · Lược đồ SQLAlchemy Async & PostgreSQL',
    summary: 'Định nghĩa ORM cho attack_events, blocked_ips, whitelist_ips, fim_baselines, vuln_findings và detection_rules.',
    language: 'python',
    code: `from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from app.core.config import settings

engine = create_async_engine(settings.database_url, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


class AttackEventModel(Base):
    __tablename__ = "attack_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_code: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    attack_type: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    payload: Mapped[str] = mapped_column(Text)
    auto_blocked: Mapped[bool] = mapped_column(Boolean, default=False)`,
  },
  {
    id: 'docker-compose',
    filename: 'docker-compose.yml',
    title: 'Giai đoạn 1–3 · Đóng gói Cụm Đồ án bằng Docker Compose',
    summary: 'Khởi chạy trọn bộ FastAPI, PostgreSQL 16, Redis 7 và Nginx WAF Reverse Proxy bằng một câu lệnh.',
    language: 'yaml',
    code: `services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: sentinel
      POSTGRES_USER: sentinel
      POSTGRES_PASSWORD: sentinel_dev_password
    ports: ["5432:5432"]

  redis:
    image: redis:7-alpine
    command: redis-server --appendonly yes
    ports: ["6379:6379"]

  sentinel-api:
    build: .
    depends_on: [postgres, redis]
    ports: ["8000:8000"]

  nginx-waf:
    image: nginx:1.27-alpine
    depends_on: [sentinel-api]
    ports: ["80:80"]`,
  },
];
