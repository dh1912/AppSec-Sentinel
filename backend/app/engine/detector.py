import html
import re
import time
import urllib.parse
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import AttackEventModel, DetectionRuleModel
from app.core.security import redact_sensitive_text

SQLI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("UNION SELECT", re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE)),
    (
        "Boolean Tautology",
        re.compile(r"('\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\"\s*or\s+1\s*=\s*1)", re.IGNORECASE),
    ),
    (
        "Stacked Query / Comment",
        re.compile(r"(;\s*(drop|delete|update|insert)\s+|--(\s|$)|/\*.*?\*/)", re.IGNORECASE),
    ),
    (
        "Time-Based Blind SQLi",
        re.compile(r"\b(sleep|pg_sleep)\s*\(|\bwaitfor\s+delay\b", re.IGNORECASE),
    ),
]

XSS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("<script> tag", re.compile(r"<\s*script\b[^>]*>", re.IGNORECASE)),
    (
        "Inline Event Handler",
        re.compile(
            r"\bon(error|load|mouseover|focus|click|toggle|input|submit|animationstart)\s*=",
            re.IGNORECASE,
        ),
    ),
    ("javascript: URI", re.compile(r"javascript\s*:", re.IGNORECASE)),
]


@dataclass
class HttpLogInput:
    source_ip: str
    method: str
    endpoint: str
    payload: str
    status_code: int = 200
    origin: str = "External"


@dataclass
class DetectionResult:
    event_code: str
    occurred_at: str
    source_ip: str
    origin: str
    method: str
    endpoint: str
    attack_type: str
    severity: str
    rule_id: str
    rule_name: str
    payload: str
    matched_pattern: str
    status: str
    auto_blocked: bool
    ttl_minutes: int
    should_auto_block: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("should_auto_block", None)
        return data


class DetectionEngine:
    """Phase 2 Detection Engine: chuẩn hóa payload chống né tránh, đối chiếu chữ ký SQLi/XSS và Sliding Window Redis ZSET."""

    def __init__(self, redis_client: redis.Redis):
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

    @staticmethod
    def strip_inline_sql_comments(text: str) -> str:
        return re.sub(r"/\*.*?\*/", "", text)

    async def sliding_window_hit(self, key: str, window_seconds: int) -> int:
        now = time.time()
        member = f"{now}:{uuid.uuid4().hex[:8]}"
        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(key, 0, now - window_seconds)
        pipe.zadd(key, {member: now})
        pipe.zcard(key)
        pipe.expire(key, window_seconds + 5)
        _, _, count, _ = await pipe.execute()
        return int(count)

    async def _load_rules(self, db: AsyncSession) -> dict[str, DetectionRuleModel]:
        rows = (await db.execute(select(DetectionRuleModel))).scalars().all()
        return {r.id: r for r in rows}

    async def update_event_block_status(
        self,
        db: AsyncSession,
        event_code: str,
        blocked: bool,
    ) -> None:
        row = (
            await db.execute(select(AttackEventModel).where(AttackEventModel.event_code == event_code))
        ).scalar_one_or_none()
        if not row:
            return
        row.auto_blocked = bool(blocked)
        row.status = "Blocked" if blocked else "Logged"
        await db.commit()

    async def inspect_request(
        self,
        db: AsyncSession,
        event: HttpLogInput,
        is_whitelisted: bool = False,
    ) -> DetectionResult | None:
        rules = await self._load_rules(db)
        normalized = self.normalize_payload(f"{event.endpoint} {event.payload}")
        comment_collapsed = self.strip_inline_sql_comments(normalized)
        comment_spaced = re.sub(r"/\*.*?\*/", " ", normalized)

        matched_rule: DetectionRuleModel | None = None
        matched_pattern = ""

        sqli_rule = rules.get("RULE-SQLI-01")
        if sqli_rule and sqli_rule.enabled:
            for label, regex in SQLI_PATTERNS:
                targets = (
                    (normalized,)
                    if label == "Stacked Query / Comment"
                    else (normalized, comment_collapsed, comment_spaced)
                )
                if any(regex.search(t) for t in targets):
                    matched_rule = sqli_rule
                    matched_pattern = label
                    break

        if not matched_rule:
            xss_rule = rules.get("RULE-XSS-01")
            if xss_rule and xss_rule.enabled:
                for label, regex in XSS_PATTERNS:
                    if regex.search(normalized):
                        matched_rule = xss_rule
                        matched_pattern = label
                        break

        if not matched_rule:
            bf_rule = rules.get("RULE-BF-01")
            if (
                bf_rule
                and bf_rule.enabled
                and "/auth/login" in event.endpoint.lower()
                and event.status_code in (401, 429)
            ):
                hits = await self.sliding_window_hit(
                    f"sentinel:win:bf:{event.source_ip}", bf_rule.window_seconds
                )
                if hits >= bf_rule.threshold_value:
                    matched_rule = bf_rule
                    matched_pattern = f"failed_logins={hits} >= {bf_rule.threshold_value}/{bf_rule.window_seconds}s"

        if not matched_rule:
            ddos_rule = rules.get("RULE-DDOS-01")
            if ddos_rule and ddos_rule.enabled:
                rps = await self.sliding_window_hit(
                    f"sentinel:win:ddos:{event.source_ip}", ddos_rule.window_seconds
                )
                if rps > ddos_rule.threshold_value:
                    matched_rule = ddos_rule
                    matched_pattern = f"rps={rps} > {ddos_rule.threshold_value}/{ddos_rule.window_seconds}s"

        if not matched_rule:
            return None

        now_iso = datetime.now(timezone.utc).isoformat()
        event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
        should_auto_block = bool(matched_rule.auto_block) and not is_whitelisted

        safe_endpoint = redact_sensitive_text(event.endpoint[:2000])
        safe_payload = redact_sensitive_text(event.payload[:4000])

        # Chỉ đánh dấu Blocked sau khi FirewallEnforcer thực thi chặn thành công
        record = AttackEventModel(
            event_code=event_code,
            source_ip=event.source_ip,
            origin=event.origin,
            method=event.method.upper(),
            endpoint=safe_endpoint,
            attack_type=matched_rule.attack_type,
            severity=matched_rule.severity,
            rule_id=matched_rule.id,
            rule_name=matched_rule.name,
            payload=safe_payload,
            matched_pattern=matched_pattern,
            status="Logged",
            auto_blocked=False,
        )
        db.add(record)
        await db.commit()

        return DetectionResult(
            event_code=event_code,
            occurred_at=now_iso,
            source_ip=event.source_ip,
            origin=event.origin,
            method=event.method.upper(),
            endpoint=safe_endpoint,
            attack_type=matched_rule.attack_type,
            severity=matched_rule.severity,
            rule_id=matched_rule.id,
            rule_name=matched_rule.name,
            payload=safe_payload,
            matched_pattern=matched_pattern,
            status="Logged",
            auto_blocked=False,
            ttl_minutes=matched_rule.block_ttl_minutes,
            should_auto_block=should_auto_block,
        )
