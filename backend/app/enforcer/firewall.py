import ipaddress
import os
import subprocess
from datetime import datetime, timedelta, timezone

import redis.asyncio as redis
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.db import BlockedIpModel, WhitelistIpModel


class FirewallEnforcer:
    """Phase 3 Active Response: tự động chặn IP qua Redis TTL, Nginx WAF denylist và iptables có bảo vệ Whitelist."""

    def __init__(self, redis_client: redis.Redis):
        self.redis = redis_client

    @staticmethod
    def validate_ip(ip: str) -> tuple[str, int]:
        parsed = ipaddress.ip_address(ip.strip())
        return str(parsed), parsed.version

    @staticmethod
    def _safe_run(args: list[str]) -> subprocess.CompletedProcess | None:
        try:
            return subprocess.run(args, check=False, capture_output=True)
        except (FileNotFoundError, OSError):
            return None

    async def is_whitelisted(self, db: AsyncSession, ip: str) -> bool:
        try:
            clean_ip, _ = self.validate_ip(ip)
        except ValueError:
            return False
        if await self.redis.sismember("sentinel:whitelist", clean_ip):
            return True
        row = await db.get(WhitelistIpModel, clean_ip)
        if row:
            await self.redis.sadd("sentinel:whitelist", clean_ip)
            return True
        return False

    async def block_ip(
        self,
        db: AsyncSession,
        ip: str,
        reason: str,
        trigger_type: str = "Auto-Rule",
        attack_type: str = "Policy",
        layer: str = "WAF Nginx",
        ttl_seconds: int = 3600,
    ) -> tuple[bool, str | None]:
        clean_ip, version = self.validate_ip(ip)
        if await self.is_whitelisted(db, clean_ip):
            return False, f"IP {clean_ip} thuộc Whitelist nên được miễn trừ chặn."

        if ttl_seconds > 0:
            await self.redis.setex(f"sentinel:blocked:{clean_ip}", ttl_seconds, reason)
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        else:
            await self.redis.set(f"sentinel:blocked:{clean_ip}", reason)
            expires_at = None

        existing = await db.get(BlockedIpModel, clean_ip)
        if existing:
            existing.hit_count += 1
            existing.reason = reason
            existing.trigger_type = trigger_type
            existing.attack_type = attack_type
            existing.layer = layer
            existing.expires_at = expires_at
            existing.blocked_at = datetime.now(timezone.utc)
        else:
            db.add(
                BlockedIpModel(
                    ip=clean_ip,
                    reason=reason,
                    trigger_type=trigger_type,
                    attack_type=attack_type,
                    layer=layer,
                    expires_at=expires_at,
                    hit_count=1,
                )
            )
        await db.commit()

        await self.sync_nginx_denylist()
        if layer == "Firewall iptables" and settings.enable_iptables:
            cmd = "ip6tables" if version == 6 else "iptables"
            check = self._safe_run([cmd, "-C", "INPUT", "-s", clean_ip, "-j", "DROP"])
            if check is not None and check.returncode != 0:
                self._safe_run([cmd, "-I", "INPUT", "1", "-s", clean_ip, "-j", "DROP"])

        return True, None

    async def unblock_ip(self, db: AsyncSession, ip: str) -> None:
        clean_ip, version = self.validate_ip(ip)
        await self.redis.delete(f"sentinel:blocked:{clean_ip}")
        await db.execute(delete(BlockedIpModel).where(BlockedIpModel.ip == clean_ip))
        await db.commit()
        await self.sync_nginx_denylist()
        if settings.enable_iptables:
            cmd = "ip6tables" if version == 6 else "iptables"
            self._safe_run([cmd, "-D", "INPUT", "-s", clean_ip, "-j", "DROP"])

    async def sync_nginx_denylist(self) -> None:
        keys = [k async for k in self.redis.scan_iter("sentinel:blocked:*")]
        ips = sorted(k.split("sentinel:blocked:")[-1] for k in keys)
        lines = [f"deny {ip};" for ip in ips]
        parent = os.path.dirname(settings.nginx_blocklist_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{settings.nginx_blocklist_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + ("\n" if lines else ""))
        os.replace(tmp_path, settings.nginx_blocklist_path)
        self._safe_run(["nginx", "-s", "reload"])
