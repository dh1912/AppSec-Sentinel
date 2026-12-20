import asyncio
import ipaddress
import logging
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

import redis.asyncio as redis
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from app.core.config import settings
from app.core.db import BlockedIpModel, WhitelistIpModel
from app.core.security import is_trusted_proxy_ip

logger = logging.getLogger("appsec.enforcer")


class FirewallEnforcer:
    """Phase 3 Active Response: tự động chặn/gỡ IP theo TTL trên Redis, Nginx WAF denylist và iptables (khi được hỗ trợ)."""

    def __init__(self, redis_client: redis.Redis):
        self.redis = redis_client

    @staticmethod
    def validate_ip(ip: str) -> tuple[str, int]:
        parsed = ipaddress.ip_address(ip.strip())
        return str(parsed), parsed.version

    @staticmethod
    def _safe_run(args: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess | None:
        try:
            return subprocess.run(args, check=False, capture_output=True, timeout=timeout)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return None

    @classmethod
    async def _safe_run_async(cls, args: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess | None:
        try:
            return await asyncio.to_thread(cls._safe_run, args, timeout)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return None

    async def is_whitelisted(self, db: AsyncSession, ip: str) -> bool:
        try:
            clean_ip, _ = self.validate_ip(ip)
        except ValueError:
            return False
        try:
            if await self.redis.sismember("sentinel:whitelist", clean_ip):
                return True
            if await self.redis.exists(f"sentinel:wl_neg:{clean_ip}"):
                return False
        except redis.RedisError as exc:
            logger.warning("Redis lookup whitelist failed for %s: %s", clean_ip, exc)
        row = await db.get(WhitelistIpModel, clean_ip)
        if row:
            try:
                await self.redis.sadd("sentinel:whitelist", clean_ip)
                await self.redis.delete(f"sentinel:wl_neg:{clean_ip}")
            except redis.RedisError as exc:
                logger.warning("Redis cache whitelist failed for %s: %s", clean_ip, exc)
            return True
        try:
            await self.redis.setex(f"sentinel:wl_neg:{clean_ip}", 30, "1")
        except redis.RedisError as exc:
            logger.warning("Redis negative cache whitelist failed for %s: %s", clean_ip, exc)
        return False

    async def sync_whitelist_cache(self, db: AsyncSession) -> int:
        """Đồng bộ toàn bộ IP whitelist từ DB vào Redis và xóa negative cache sentinel:wl_neg:* tương ứng."""
        rows = (await db.execute(select(WhitelistIpModel))).scalars().all()
        synced = 0
        for row in rows:
            try:
                clean_ip, _ = self.validate_ip(row.ip)
            except ValueError:
                continue
            try:
                await self.redis.sadd("sentinel:whitelist", clean_ip)
                await self.redis.delete(f"sentinel:wl_neg:{clean_ip}")
                synced += 1
            except redis.RedisError as exc:
                logger.warning("Redis whitelist sync failed for %s: %s", clean_ip, exc)
        return synced

    async def block_ip(
        self,
        db: AsyncSession,
        ip: str,
        reason: str,
        trigger_type: str = "Auto-Rule",
        attack_type: str = "Policy",
        layer: str = "WAF Nginx",
        ttl_seconds: int = 3600,
        caller_ip: str | None = None,
    ) -> tuple[bool, str | None, str]:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds phải lớn hơn hoặc bằng 0.")
        clean_ip, version = self.validate_ip(ip)
        parsed_ip = ipaddress.ip_address(clean_ip)
        if parsed_ip.is_loopback:
            return (
                False,
                f"IP {clean_ip} là địa chỉ loopback nên không được phép chặn.",
                "loopback_protected",
            )
        if is_trusted_proxy_ip(clean_ip, settings.trusted_proxies):
            return (
                False,
                f"IP {clean_ip} thuộc danh sách proxy tin cậy/hạ tầng nội bộ nên không được phép chặn.",
                "trusted_proxy_protected",
            )
        if caller_ip:
            try:
                clean_caller, _ = self.validate_ip(caller_ip)
                if clean_ip == clean_caller:
                    return (
                        False,
                        f"Không thể tự chặn địa chỉ IP của chính phiên đang thao tác ({clean_ip}).",
                        "self_ip_protected",
                    )
            except ValueError:
                pass
        if await self.is_whitelisted(db, clean_ip):
            return False, f"IP {clean_ip} thuộc Whitelist nên được miễn trừ chặn.", "whitelisted"

        expires_at = (
            datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
            if ttl_seconds > 0
            else None
        )

        redis_ok = True
        try:
            if ttl_seconds > 0:
                await self.redis.setex(f"sentinel:blocked:{clean_ip}", ttl_seconds, reason)
            else:
                await self.redis.set(f"sentinel:blocked:{clean_ip}", reason)
        except redis.RedisError as exc:
            logger.error("Redis block failed for %s: %s", clean_ip, exc)
            redis_ok = False

        iptables_ok = False
        iptables_state = "not_requested"
        status_note: str | None = None

        if layer == "Firewall iptables":
            if not settings.enable_iptables:
                iptables_state = "disabled"
                status_note = "Lớp iptables đang tắt trong cấu hình container; chỉ đồng bộ chặn ở Redis & Nginx WAF."
            else:
                cmd = "ip6tables" if version == 6 else "iptables"
                check = await self._safe_run_async([cmd, "-C", "INPUT", "-s", clean_ip, "-j", "DROP"])
                if check is None:
                    iptables_state = "unsupported"
                    status_note = f"Không tìm thấy {cmd} trong container hoặc lệnh quá thời gian; đã chuyển dự phòng sang Nginx WAF."
                elif check.returncode == 0:
                    iptables_ok = True
                    iptables_state = "enforced"
                else:
                    added = await self._safe_run_async([cmd, "-I", "INPUT", "1", "-s", clean_ip, "-j", "DROP"])
                    if added is not None and added.returncode == 0:
                        iptables_ok = True
                        iptables_state = "enforced"
                    else:
                        iptables_state = "permission_denied"
                        status_note = (
                            f"Container không đủ quyền NET_ADMIN cho {cmd}; chỉ áp dụng chặn ở Redis & Nginx WAF."
                        )

        nginx_ok = await self.sync_nginx_denylist(db, include_ips={clean_ip})

        if not redis_ok and not nginx_ok and not iptables_ok:
            return (
                False,
                "Không thể áp dụng chặn trên Redis, Nginx WAF hoặc iptables; trạng thái vẫn giữ nguyên.",
                "block_failed",
            )

        if not nginx_ok and not redis_ok and iptables_ok:
            enforcement_status = "iptables_only_redis_nginx_failed"
            effective_layer = "Firewall iptables"
            status_note = "Chỉ chèn được quy tắc iptables; Redis và Nginx WAF không đồng bộ được."
        elif not nginx_ok:
            enforcement_status = "redis_only_nginx_sync_failed"
            effective_layer = "Firewall iptables" if iptables_ok else "WAF Nginx"
            status_note = (
                (status_note + " ") if status_note else ""
            ) + "Không ghi được tệp blocked_ips.conf của Nginx WAF."
        elif not redis_ok:
            enforcement_status = "redis_failed_nginx_only"
            effective_layer = "Firewall iptables" if iptables_ok else "WAF Nginx"
            status_note = (
                (status_note + " ") if status_note else ""
            ) + "Không ghi được khóa chặn vào Redis; chỉ áp dụng qua Nginx WAF."
        elif layer == "Firewall iptables":
            if iptables_ok:
                enforcement_status = "iptables_and_nginx_enforced"
                effective_layer = "Firewall iptables"
            elif iptables_state == "disabled":
                enforcement_status = "iptables_disabled_nginx_only"
                effective_layer = "WAF Nginx"
            elif iptables_state == "unsupported":
                enforcement_status = "iptables_unsupported_nginx_only"
                effective_layer = "WAF Nginx"
            else:
                enforcement_status = "iptables_permission_denied_nginx_only"
                effective_layer = "WAF Nginx"
        else:
            enforcement_status = "nginx_conf_synced"
            effective_layer = "WAF Nginx"

        existing = await db.get(BlockedIpModel, clean_ip)
        if existing:
            existing.hit_count += 1
            existing.reason = reason
            existing.trigger_type = trigger_type
            existing.attack_type = attack_type
            existing.layer = effective_layer
            existing.enforcement_status = enforcement_status
            existing.expires_at = expires_at
            existing.blocked_at = datetime.now(timezone.utc)
        else:
            db.add(
                BlockedIpModel(
                    ip=clean_ip,
                    reason=reason,
                    trigger_type=trigger_type,
                    attack_type=attack_type,
                    layer=effective_layer,
                    enforcement_status=enforcement_status,
                    expires_at=expires_at,
                    hit_count=1,
                )
            )
        try:
            await db.commit()
        except Exception:
            await db.rollback()
            # Re-sync denylist from authoritative DB state to avoid leaving blocked_ips.conf out of sync.
            await self.sync_nginx_denylist(db)
            raise
        return True, status_note, enforcement_status

    async def unblock_ip(self, db: AsyncSession, ip: str) -> tuple[bool, str, str | None]:
        clean_ip, version = self.validate_ip(ip)
        try:
            await self.redis.delete(f"sentinel:blocked:{clean_ip}")
        except redis.RedisError as exc:
            logger.error("Redis delete failed while unblocking %s: %s", clean_ip, exc)
            existing = await db.get(BlockedIpModel, clean_ip)
            if existing:
                existing.enforcement_status = "unblock_redis_failed"
                await db.commit()
            return (
                False,
                "unblock_redis_failed",
                "Không thể xóa khóa chặn trên Redis; IP vẫn còn bị chặn ở lớp WAF và cần đồng bộ lại.",
            )

        if settings.enable_iptables:
            cmd = "ip6tables" if version == 6 else "iptables"
            await self._safe_run_async([cmd, "-D", "INPUT", "-s", clean_ip, "-j", "DROP"])

        await db.execute(delete(BlockedIpModel).where(BlockedIpModel.ip == clean_ip))
        await db.commit()

        nginx_ok = await self.sync_nginx_denylist(db)
        if not nginx_ok:
            logger.error("Nginx blocklist sync failed while unblocking %s", clean_ip)
            return (
                False,
                "unblock_nginx_sync_failed",
                "Đã gỡ khỏi Redis và PostgreSQL nhưng không ghi được tệp blocked_ips.conf của Nginx.",
            )
        return True, "unblocked", None

    async def reap_expired_blocks(self, db: AsyncSession) -> int:
        """Gỡ các bản ghi chặn hết TTL khỏi Redis, PostgreSQL, iptables và cập nhật lại blocked_ips.conf."""
        now = datetime.now(timezone.utc)
        expired_rows = (
            await db.execute(
                select(BlockedIpModel).where(
                    BlockedIpModel.expires_at.is_not(None),
                    BlockedIpModel.expires_at <= now,
                )
            )
        ).scalars().all()

        if not expired_rows:
            return 0

        reaped_count = 0
        for row in expired_rows:
            try:
                clean_ip, version = self.validate_ip(row.ip)
            except ValueError:
                clean_ip, version = row.ip, 4
            redis_deleted = True
            try:
                await self.redis.delete(f"sentinel:blocked:{clean_ip}")
            except redis.RedisError as exc:
                logger.error("Redis delete failed during TTL reap for %s: %s", clean_ip, exc)
                redis_deleted = False

            if not redis_deleted:
                row.enforcement_status = "unblock_redis_failed"
                continue

            if settings.enable_iptables:
                cmd = "ip6tables" if version == 6 else "iptables"
                await self._safe_run_async([cmd, "-D", "INPUT", "-s", clean_ip, "-j", "DROP"])
            await db.delete(row)
            reaped_count += 1

        try:
            await db.commit()
        except Exception as exc:
            await db.rollback()
            logger.warning("TTL reap commit conflict (likely concurrent worker): %s", exc)
            return 0
        nginx_ok = await self.sync_nginx_denylist(db)
        if not nginx_ok:
            logger.warning("Failed to sync blocked_ips.conf during TTL reap.")
        return reaped_count

    async def resync_enforcement(self, db: AsyncSession) -> dict[str, int | bool]:
        """Đồng bộ lại các IP đang bị chặn giữa PostgreSQL, Redis và Nginx WAF sau sự cố tạm thời."""
        reaped = await self.reap_expired_blocks(db)
        await self.sync_whitelist_cache(db)
        now = datetime.now(timezone.utc)
        active_rows = (await db.execute(select(BlockedIpModel))).scalars().all()
        redis_synced = 0
        for row in active_rows:
            try:
                clean_ip, _ = self.validate_ip(row.ip)
            except ValueError:
                continue
            try:
                if row.expires_at is not None:
                    ttl = max(1, int((row.expires_at - now).total_seconds()))
                    await self.redis.setex(f"sentinel:blocked:{clean_ip}", ttl, row.reason)
                else:
                    await self.redis.set(f"sentinel:blocked:{clean_ip}", row.reason)
                redis_synced += 1
            except redis.RedisError as exc:
                logger.error("Failed to resync %s into Redis: %s", clean_ip, exc)

        nginx_ok = await self.sync_nginx_denylist(db)
        if nginx_ok:
            for row in active_rows:
                if row.enforcement_status in ("redis_failed_nginx_only", "redis_only_nginx_sync_failed", "unblock_redis_failed"):
                    row.enforcement_status = "nginx_conf_synced"
            await db.commit()
        return {
            "reaped": reaped,
            "active_synced": redis_synced,
            "nginx_synced": nginx_ok,
        }

    async def sync_nginx_denylist(
        self,
        db: AsyncSession | None = None,
        include_ips: set[str] | None = None,
    ) -> bool:
        """Ghi nguyên tử danh sách IP bị chặn vào blocked_ips.conf để watcher bên trong nginx-waf tự reload."""
        ips_set: set[str] = set(include_ips or set())
        if db is not None:
            now = datetime.now(timezone.utc)
            rows = (await db.execute(select(BlockedIpModel))).scalars().all()
            for row in rows:
                if row.expires_at is not None and row.expires_at <= now:
                    continue
                try:
                    clean_ip, _ = self.validate_ip(row.ip)
                    ips_set.add(clean_ip)
                except ValueError:
                    continue
        else:
            try:
                keys = [k async for k in self.redis.scan_iter("sentinel:blocked:*")]
                for k in keys:
                    candidate = k.split("sentinel:blocked:")[-1]
                    try:
                        clean_ip, _ = self.validate_ip(candidate)
                        ips_set.add(clean_ip)
                    except ValueError:
                        continue
            except redis.RedisError as exc:
                logger.error("Redis scan failed during Nginx denylist sync: %s", exc)
                return False

        lines = [f"deny {ip};" for ip in sorted(ips_set)]
        content = "\n".join(lines) + ("\n" if lines else "")
        parent = os.path.dirname(settings.nginx_blocklist_path) or "."
        lock_path = f"{settings.nginx_blocklist_path}.lock"
        lock_fd: int | None = None
        tmp_path: str | None = None
        try:
            os.makedirs(parent, exist_ok=True)
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent,
                prefix=".blocked_ips.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = handle.name
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, settings.nginx_blocklist_path)
            tmp_path = None
            return True
        except OSError as exc:
            logger.error("Failed to write Nginx blocklist file %s: %s", settings.nginx_blocklist_path, exc)
            return False
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            if lock_fd is not None:
                if fcntl is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                os.close(lock_fd)
