from datetime import datetime, timezone
from typing import AsyncGenerator

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.core.config import settings

engine = create_async_engine(settings.database_url, echo=False, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


class AttackEventModel(Base):
    __tablename__ = "attack_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_code: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    origin: Mapped[str] = mapped_column(String(64), default="External")
    method: Mapped[str] = mapped_column(String(16))
    endpoint: Mapped[str] = mapped_column(Text)
    attack_type: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    rule_id: Mapped[str] = mapped_column(String(32))
    rule_name: Mapped[str] = mapped_column(String(255))
    payload: Mapped[str] = mapped_column(Text)
    matched_pattern: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(24), default="Logged")
    auto_blocked: Mapped[bool] = mapped_column(Boolean, default=False)


class BlockedIpModel(Base):
    __tablename__ = "blocked_ips"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    reason: Mapped[str] = mapped_column(Text)
    trigger_type: Mapped[str] = mapped_column(String(16), default="Auto-Rule")
    attack_type: Mapped[str] = mapped_column(String(32), default="Policy")
    layer: Mapped[str] = mapped_column(String(32), default="WAF Nginx")
    enforcement_status: Mapped[str] = mapped_column(String(64), default="nginx_conf_synced")
    blocked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=1)


class WhitelistIpModel(Base):
    __tablename__ = "whitelist_ips"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(255))
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class FimBaselineModel(Base):
    __tablename__ = "fim_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    file_path: Mapped[str] = mapped_column(Text, unique=True)
    service_name: Mapped[str] = mapped_column(String(64))
    baseline_sha256: Mapped[str] = mapped_column(String(64))
    current_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="Verified")
    changed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_checked: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class VulnFindingModel(Base):
    __tablename__ = "vuln_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    cve_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(Text)
    component: Mapped[str] = mapped_column(String(128))
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    severity: Mapped[str] = mapped_column(String(16))
    remediation: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="Open")
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class DetectionRuleModel(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    attack_type: Mapped[str] = mapped_column(String(32))
    mechanism: Mapped[str] = mapped_column(String(128))
    threshold_value: Mapped[int] = mapped_column(Integer, default=1)
    window_seconds: Mapped[int] = mapped_column(Integer, default=1)
    severity: Mapped[str] = mapped_column(String(16), default="High")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    auto_block: Mapped[bool] = mapped_column(Boolean, default=True)
    block_ttl_minutes: Mapped[int] = mapped_column(Integer, default=60)


class AdminCredentialModel(Base):
    __tablename__ = "admin_credentials"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="primary")
    salt_b64: Mapped[str] = mapped_column(String(64))
    password_hash_b64: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


DEFAULT_RULES = [
    DetectionRuleModel(
        id="RULE-SQLI-01",
        name="Phát hiện mẫu SQL Injection UNION/Boolean",
        attack_type="SQLi",
        mechanism="URL-Decode + Regex Signature Matcher",
        threshold_value=1,
        window_seconds=1,
        severity="Critical",
        enabled=True,
        auto_block=True,
        block_ttl_minutes=60,
    ),
    DetectionRuleModel(
        id="RULE-XSS-01",
        name="Chặn mã thực thi Reflected/Stored XSS",
        attack_type="XSS",
        mechanism="HTML Unescape + Script/Event Pattern",
        threshold_value=1,
        window_seconds=1,
        severity="High",
        enabled=True,
        auto_block=True,
        block_ttl_minutes=30,
    ),
    DetectionRuleModel(
        id="RULE-BF-01",
        name="Vượt ngưỡng đăng nhập thất bại (Sliding Window)",
        attack_type="Brute-force",
        mechanism="Redis ZSET Sliding Window trên /auth/login",
        threshold_value=10,
        window_seconds=60,
        severity="High",
        enabled=True,
        auto_block=True,
        block_ttl_minutes=30,
    ),
    DetectionRuleModel(
        id="RULE-DDOS-01",
        name="Đột biến lưu lượng HTTP Flood (Redis ZSET 10s)",
        attack_type="DDoS",
        mechanism="Redis Sorted Set đếm request/IP",
        threshold_value=120,
        window_seconds=10,
        severity="Critical",
        enabled=True,
        auto_block=True,
        block_ttl_minutes=60,
    ),
    DetectionRuleModel(
        id="RULE-FIM-01",
        name="Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm",
        attack_type="FIM",
        mechanism="Python Watchdog + SHA-256 Baseline Diff",
        threshold_value=1,
        window_seconds=5,
        severity="Critical",
        enabled=True,
        auto_block=False,
        block_ttl_minutes=0,
    ),
]


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.exec_driver_sql(
            "ALTER TABLE blocked_ips ADD COLUMN IF NOT EXISTS enforcement_status VARCHAR(64) DEFAULT 'nginx_conf_synced'"
        )
        await conn.exec_driver_sql(
            "ALTER TABLE vuln_findings ALTER COLUMN cvss DROP NOT NULL"
        )
        await conn.exec_driver_sql(
            "ALTER TABLE vuln_findings DROP CONSTRAINT IF EXISTS vuln_findings_cve_id_key"
        )
        await conn.exec_driver_sql(
            "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS finding_key VARCHAR(255)"
        )
        await conn.exec_driver_sql(
            "UPDATE vuln_findings SET finding_key = cve_id || '::' || component WHERE finding_key IS NULL"
        )
        await conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_vuln_findings_finding_key ON vuln_findings (finding_key)"
        )

    async with AsyncSessionLocal() as session:
        existing_rules = (await session.execute(select(DetectionRuleModel))).scalars().all()
        if not existing_rules:
            session.add_all(DEFAULT_RULES)
        for ip in settings.default_whitelist:
            exists = await session.get(WhitelistIpModel, ip)
            if not exists:
                session.add(WhitelistIpModel(ip=ip, label="Whitelist mặc định hệ thống"))
        await session.commit()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session
