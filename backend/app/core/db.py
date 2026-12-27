from datetime import datetime, timezone
from typing import AsyncGenerator

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, String, Text, inspect as sa_inspect, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.core.config import settings

ADVISORY_LOCK_INIT_ID = 72819401
WHITELIST_SEEDED_FLAG = "whitelist_seeded_v1"
RULES_V2_SEEDED_FLAG = "rules_v2_seeded"

engine = create_async_engine(settings.database_url, echo=False, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


class AttackEventModel(Base):
    __tablename__ = "attack_events"
    __table_args__ = (
        Index("ix_attack_events_type_occurred", "attack_type", "occurred_at"),
    )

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
    detection_source: Mapped[str] = mapped_column(String(16), default="rule")
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)


class BlockedIpModel(Base):
    __tablename__ = "blocked_ips"
    __table_args__ = (
        Index("ix_blocked_ips_expires_at", "expires_at"),
    )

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
    last_seen_at: Mapped[datetime] = mapped_column(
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
    block_request: Mapped[bool] = mapped_column(Boolean, default=True)
    block_ttl_minutes: Mapped[int] = mapped_column(Integer, default=60)
    mode: Mapped[str] = mapped_column(String(24), default="enforce")
    anomaly_threshold: Mapped[int] = mapped_column(Integer, default=5)


class AdminCredentialModel(Base):
    __tablename__ = "admin_credentials"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="primary")
    salt_b64: Mapped[str] = mapped_column(String(64))
    password_hash_b64: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class SystemFlagModel(Base):
    __tablename__ = "system_flags"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255), default="true")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    actor: Mapped[str] = mapped_column(String(64), index=True)
    actor_role: Mapped[str] = mapped_column(String(24), default="admin")
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    outcome: Mapped[str] = mapped_column(String(24), default="success")
    details_json: Mapped[str] = mapped_column(Text, default="{}")


class UserAccountModel(Base):
    __tablename__ = "user_accounts"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(24), default="viewer")
    salt_b64: Mapped[str] = mapped_column(String(64))
    password_hash_b64: Mapped[str] = mapped_column(String(128))
    totp_secret: Mapped[str | None] = mapped_column(String(256), nullable=True, default=None)
    pending_totp_secret: Mapped[str | None] = mapped_column(String(256), nullable=True, default=None)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_used_totp_step: Mapped[int] = mapped_column(Integer, default=0)
    recovery_codes_json: Mapped[str] = mapped_column(Text, default="[]")
    token_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


def _build_default_rules() -> list[DetectionRuleModel]:
    """Tạo mới các ORM instance (transient) cho bộ rule mặc định để mỗi lần seed đều INSERT an toàn."""
    return [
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
            mode="enforce",
        ),
        DetectionRuleModel(
            id="RULE-TRAV-01",
            name="Chặn truy cập tệp ngoài thư mục gốc (Path Traversal)",
            attack_type="Path Traversal",
            mechanism="Canonical URL-Decode + Traversal Signature",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        DetectionRuleModel(
            id="RULE-CMDI-01",
            name="Phát hiện thực thi lệnh hệ điều hành (OS Command Injection)",
            attack_type="CMDi",
            mechanism="Shell Metacharacter + Command Signature",
            threshold_value=1,
            window_seconds=1,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        DetectionRuleModel(
            id="RULE-SSRF-01",
            name="Ngăn chặn giả mạo yêu cầu nội bộ & Cloud Metadata (SSRF)",
            attack_type="SSRF",
            mechanism="Internal Loopback & 169.254.169.254 URI Matcher",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=True,
            block_request=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        DetectionRuleModel(
            id="RULE-NOSQLI-01",
            name="Phát hiện toán tử NoSQL Injection ($ne/$gt/$where/$regex)",
            attack_type="NoSQLi",
            mechanism="JSON Operator Key Inspector",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=False,
            block_request=False,
            block_ttl_minutes=30,
            mode="detect_only",
        ),
        DetectionRuleModel(
            id="RULE-SSTI-01",
            name="Phát hiện Server-Side Template Injection (SSTI)",
            attack_type="SSTI",
            mechanism="Template Expression Signature Matcher",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=False,
            block_request=False,
            block_ttl_minutes=30,
            mode="detect_only",
        ),
        DetectionRuleModel(
            id="RULE-MALFORMED-01",
            name="Chặn dữ liệu JSON lồng sâu bất thường (Malformed-Input)",
            attack_type="Malformed-Input",
            mechanism="JSON Depth Guard",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=False,
            block_request=True,
            block_ttl_minutes=15,
            mode="enforce",
        ),
    ]


DEFAULT_RULES = _build_default_rules()


async def _seed_initial_data(session: AsyncSession) -> None:
    default_rules = _build_default_rules()
    existing_rules = (await session.execute(select(DetectionRuleModel))).scalars().all()
    if not existing_rules:
        session.add_all(default_rules)
        session.add(SystemFlagModel(key=RULES_V2_SEEDED_FLAG, value="1"))
    else:
        rules_v2_flag = await session.get(SystemFlagModel, RULES_V2_SEEDED_FLAG)
        if rules_v2_flag is None:
            for default_rule in default_rules:
                if await session.get(DetectionRuleModel, default_rule.id) is None:
                    session.add(default_rule)
            session.add(SystemFlagModel(key=RULES_V2_SEEDED_FLAG, value="1"))

    whitelist_seeded = await session.get(SystemFlagModel, WHITELIST_SEEDED_FLAG)
    if whitelist_seeded is None:
        for ip in settings.default_whitelist:
            exists = await session.get(WhitelistIpModel, ip)
            if not exists:
                session.add(WhitelistIpModel(ip=ip, label="Whitelist mặc định hệ thống"))
        session.add(SystemFlagModel(key=WHITELIST_SEEDED_FLAG, value="1"))

    await session.commit()


def _verify_tables_exist(sync_conn) -> list[str]:
    inspector = sa_inspect(sync_conn)
    existing_tables = set(inspector.get_table_names())
    expected_tables = set(getattr(Base.metadata, "tables", {}).keys())
    return sorted(expected_tables - existing_tables)


async def init_db(target_engine=None, session_factory=None) -> None:
    active_engine = target_engine or engine
    active_session_factory = session_factory or AsyncSessionLocal
    async with active_engine.begin() as conn:
        dialect_name = getattr(getattr(conn, "dialect", None), "name", "")
        is_pg = dialect_name == "postgresql"
        if is_pg:
            await conn.exec_driver_sql(f"SELECT pg_advisory_lock({ADVISORY_LOCK_INIT_ID})")
        try:
            if settings.app_env.strip().lower() == "production":
                missing_tables = await conn.run_sync(_verify_tables_exist)
                if missing_tables:
                    raise RuntimeError(
                        f"Chưa chạy alembic upgrade head (thiếu bảng: {', '.join(missing_tables)})."
                    )
            else:
                await conn.run_sync(Base.metadata.create_all)
            async with active_session_factory() as session:
                await _seed_initial_data(session)
        finally:
            if is_pg:
                await conn.exec_driver_sql(f"SELECT pg_advisory_unlock({ADVISORY_LOCK_INIT_ID})")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session

