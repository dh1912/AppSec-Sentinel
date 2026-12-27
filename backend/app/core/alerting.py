"""External alerting dispatcher: Slack, Telegram, Email (SMTP), and signed Webhook.

Includes SSRF-safe URL validation, IPv4/IPv6 private-range blocking, pre-connect
DNS resolution with IP pinning (anti DNS rebinding), disabled HTTP redirects
via httpx, BoundedTTLCache deduplication, and repeat-count severity escalation.
All secrets and endpoints come strictly from environment variables.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import smtplib
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

import httpx

from app.core.throttle import BoundedTTLCache

logger = logging.getLogger("appsec.alerting")

SEVERITY_RANK: dict[str, int] = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}
RANK_TO_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal", "metadata.internal"})


def _is_safe_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool = False,
) -> bool:
    """Reject loopback, private, link-local, metadata, multicast, unspecified, and reserved IPs (IPv4 & IPv6)."""
    if allow_private:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _is_safe_webhook_url(raw_url: str, *, allow_private: bool = False) -> bool:
    """Validate outbound webhook URL syntax against SSRF (scheme + hostname + IP literals)."""
    try:
        parsed = urllib.parse.urlparse((raw_url or "").strip())
    except ValueError:
        return False
    if parsed.scheme not in ("https", "http"):
        return False
    if not allow_private and parsed.scheme != "https":
        return False
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return False
    if not allow_private and hostname in _BLOCKED_HOSTNAMES:
        return False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return _is_safe_ip(ip_obj, allow_private=allow_private)
    except ValueError:
        # Domain name — must still pass DNS resolution check in _resolve_and_pin_target().
        return True


def _parse_webhook_target(
    raw_url: str,
    *,
    allow_private: bool = False,
) -> tuple[str, str, int, str, str, ipaddress.IPv4Address | ipaddress.IPv6Address | None] | None:
    """Validate URL syntax and return (scheme, hostname, port, default_port_target_path, host_header, literal_ip)."""
    if not _is_safe_webhook_url(raw_url, allow_private=allow_private):
        return None
    parsed = urllib.parse.urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().rstrip(".")
    default_port = 443 if scheme == "https" else 80
    try:
        port = parsed.port or default_port
    except ValueError:
        return None

    try:
        literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    host_header = f"{hostname}:{port}" if port != default_port else hostname
    if ":" in hostname and not hostname.startswith("["):
        host_header = f"[{hostname}]:{port}" if port != default_port else f"[{hostname}]"
    path = parsed.path or "/"
    target_path = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, hostname, port, target_path, host_header, literal_ip


def _finalize_pinned_target(
    scheme: str,
    hostname: str,
    port: int,
    target_path: str,
    host_header: str,
    infos: list[Any],
    *,
    allow_private: bool = False,
) -> tuple[str, str, int, str, str] | None:
    """Verify EVERY resolved IP passes SSRF policy and pin the first validated IP."""
    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        addr = info[4][0]
        try:
            resolved_ips.append(ipaddress.ip_address(addr))
        except ValueError:
            continue

    if not resolved_ips:
        return None
    for ip_obj in resolved_ips:
        if not _is_safe_ip(ip_obj, allow_private=allow_private):
            logger.warning("Refusing alert webhook resolving to non-public IP %s (%s).", ip_obj, hostname)
            return None

    pinned_ip = str(resolved_ips[0])
    host_for_url = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_url = f"{scheme}://{host_for_url}:{port}{target_path}"
    return pinned_url, host_header, port, hostname, scheme


def _resolve_and_pin_target(
    raw_url: str,
    *,
    allow_private: bool = False,
) -> tuple[str, str, int, str, str] | None:
    """Sync DNS resolution + SSRF IP pinning (for CLI/thread callers)."""
    parsed_target = _parse_webhook_target(raw_url, allow_private=allow_private)
    if parsed_target is None:
        return None
    scheme, hostname, port, target_path, host_header, literal_ip = parsed_target
    if literal_ip is not None:
        infos: list[Any] = [(0, socket.SOCK_STREAM, 0, "", (str(literal_ip), port))]
    else:
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            logger.warning("Alert webhook DNS resolution failed for %s: %s", hostname, exc)
            return None
    return _finalize_pinned_target(
        scheme, hostname, port, target_path, host_header, infos, allow_private=allow_private
    )


async def _resolve_and_pin_target_async(
    raw_url: str,
    *,
    allow_private: bool = False,
    dns_timeout_seconds: float = 3.0,
) -> tuple[str, str, int, str, str] | None:
    """Non-blocking DNS resolution + SSRF IP pinning using event-loop getaddrinfo with timeout."""
    parsed_target = _parse_webhook_target(raw_url, allow_private=allow_private)
    if parsed_target is None:
        return None
    scheme, hostname, port, target_path, host_header, literal_ip = parsed_target
    if literal_ip is not None:
        infos: list[Any] = [(0, socket.SOCK_STREAM, 0, "", (str(literal_ip), port))]
    else:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM),
                timeout=dns_timeout_seconds,
            )
        except TimeoutError:
            logger.warning("Alert webhook DNS resolution timed out for %s (%.1fs).", hostname, dns_timeout_seconds)
            return None
        except OSError as exc:
            logger.warning("Alert webhook DNS resolution failed for %s: %s", hostname, exc)
            return None
    return _finalize_pinned_target(
        scheme, hostname, port, target_path, host_header, infos, allow_private=allow_private
    )


def escalate_severity(base_severity: str, repeat_count: int, escalate_after: int = 3) -> str:
    """Escalate alert severity upward when the same signature repeats beyond threshold."""
    base_rank = SEVERITY_RANK.get(base_severity, 2)
    if escalate_after <= 0 or repeat_count < escalate_after:
        return RANK_TO_SEVERITY.get(base_rank, "Medium")
    boosted = min(4, base_rank + 1)
    return RANK_TO_SEVERITY[boosted]


def sign_webhook_payload(secret: str, body_bytes: bytes) -> str:
    """Compute HMAC-SHA256 hex digest for outbound signed webhooks."""
    return hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


@dataclass
class AlertNotification:
    event_code: str
    attack_type: str
    severity: str
    source_ip: str
    endpoint: str
    rule_id: str
    summary: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertingConfig:
    slack_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    webhook_url: str = ""
    webhook_secret: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    min_severity: str = "High"
    dedup_seconds: float = 300.0
    escalate_after_count: int = 3
    allow_private_webhooks: bool = False
    http_timeout_seconds: float = 5.0
    dns_timeout_seconds: float = 3.0

    @classmethod
    def from_env(cls) -> AlertingConfig:
        return cls(
            slack_webhook_url=(os.getenv("ALERT_SLACK_WEBHOOK_URL") or "").strip(),
            telegram_bot_token=(os.getenv("ALERT_TELEGRAM_BOT_TOKEN") or "").strip(),
            telegram_chat_id=(os.getenv("ALERT_TELEGRAM_CHAT_ID") or "").strip(),
            webhook_url=(os.getenv("ALERT_WEBHOOK_URL") or "").strip(),
            webhook_secret=(os.getenv("ALERT_WEBHOOK_SECRET") or "").strip(),
            smtp_host=(os.getenv("ALERT_SMTP_HOST") or "").strip(),
            smtp_port=int(os.getenv("ALERT_SMTP_PORT") or "587"),
            smtp_user=(os.getenv("ALERT_SMTP_USER") or "").strip(),
            smtp_password=(os.getenv("ALERT_SMTP_PASSWORD") or "").strip(),
            smtp_from=(os.getenv("ALERT_SMTP_FROM") or "").strip(),
            smtp_to=(os.getenv("ALERT_SMTP_TO") or "").strip(),
            min_severity=(os.getenv("ALERT_MIN_SEVERITY") or "High").strip().title(),
            dedup_seconds=float(os.getenv("ALERT_DEDUP_SECONDS") or "300"),
            escalate_after_count=int(os.getenv("ALERT_ESCALATE_AFTER_COUNT") or "3"),
            allow_private_webhooks=(os.getenv("ALERT_ALLOW_PRIVATE_WEBHOOKS") or "").strip().lower() == "true",
        )


class AlertDispatcher:
    """Dedup + escalate + fan-out security alerts to configured external channels."""

    def __init__(self, config: AlertingConfig | None = None) -> None:
        self.config = config or AlertingConfig.from_env()
        self._dedup = BoundedTTLCache(maxsize=2048, ttl_seconds=max(0.0, self.config.dedup_seconds))
        self._repeat_counts: dict[str, int] = {}

    def _dedup_key(self, alert: AlertNotification) -> str:
        return f"{alert.attack_type}:{alert.rule_id}:{alert.source_ip}"

    def prepare(self, alert: AlertNotification, *, now: float | None = None) -> tuple[bool, str]:
        """Return (should_send, effective_severity) applying escalation and dedup."""
        key = self._dedup_key(alert)
        count = self._repeat_counts.get(key, 0) + 1
        self._repeat_counts[key] = count
        if len(self._repeat_counts) > 2048:
            oldest = next(iter(self._repeat_counts))
            self._repeat_counts.pop(oldest, None)

        effective_severity = escalate_severity(alert.severity, count, self.config.escalate_after_count)
        min_rank = SEVERITY_RANK.get(self.config.min_severity, 3)
        eff_rank = SEVERITY_RANK.get(effective_severity, 2)
        if eff_rank < min_rank:
            return False, effective_severity

        was_escalated = eff_rank > SEVERITY_RANK.get(alert.severity, 2)
        if was_escalated and count == self.config.escalate_after_count:
            return True, effective_severity

        if not self._dedup.allow(key, now=now):
            return False, effective_severity
        return True, effective_severity

    @staticmethod
    def _build_pinned_request_from_target(
        target: tuple[str, str, int, str, str] | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[str, bytes, dict[str, str], dict[str, str]] | None:
        if target is None:
            logger.warning("Refusing unsafe alert webhook URL.")
            return None
        pinned_url, host_header, _port, hostname, scheme = target
        body = json.dumps(payload).encode("utf-8")
        req_headers = {"Content-Type": "application/json", "Host": host_header}
        if headers:
            req_headers.update(headers)
        extensions: dict[str, str] = {}
        if scheme == "https":
            extensions["sni_hostname"] = hostname
        return pinned_url, body, req_headers, extensions

    def _build_pinned_request(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[str, bytes, dict[str, str], dict[str, str]] | None:
        target = _resolve_and_pin_target(url, allow_private=self.config.allow_private_webhooks)
        return self._build_pinned_request_from_target(target, payload, headers=headers)

    async def _build_pinned_request_async(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[str, bytes, dict[str, str], dict[str, str]] | None:
        target = await _resolve_and_pin_target_async(
            url,
            allow_private=self.config.allow_private_webhooks,
            dns_timeout_seconds=self.config.dns_timeout_seconds,
        )
        return self._build_pinned_request_from_target(target, payload, headers=headers)

    async def _post_json_async(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> bool:
        prepared = await self._build_pinned_request_async(url, payload, headers=headers)
        if prepared is None:
            return False
        pinned_url, body, req_headers, extensions = prepared
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=self.config.http_timeout_seconds,
            ) as client:
                resp = await client.post(
                    pinned_url,
                    content=body,
                    headers=req_headers,
                    extensions=extensions or None,
                )
            status_code = int(getattr(resp, "status_code", 0))
            if 300 <= status_code < 400:
                logger.warning("Refusing redirect response (%s) from alert webhook.", status_code)
                return False
            return 200 <= status_code < 300
        except (httpx.HTTPError, OSError) as exc:
            logger.warning("Alert webhook delivery failed: %s", exc)
            return False

    def _post_json(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> bool:
        prepared = self._build_pinned_request(url, payload, headers=headers)
        if prepared is None:
            return False
        pinned_url, body, req_headers, extensions = prepared
        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.config.http_timeout_seconds,
            ) as client:
                resp = client.post(
                    pinned_url,
                    content=body,
                    headers=req_headers,
                    extensions=extensions or None,
                )
            status_code = int(getattr(resp, "status_code", 0))
            if 300 <= status_code < 400:
                logger.warning("Refusing redirect response (%s) from alert webhook.", status_code)
                return False
            return 200 <= status_code < 300
        except (httpx.HTTPError, OSError) as exc:
            logger.warning("Alert webhook delivery failed: %s", exc)
            return False

    def _send_email(self, subject: str, body: str) -> bool:
        cfg = self.config
        if not (cfg.smtp_host and cfg.smtp_from and cfg.smtp_to):
            return False
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.smtp_from
        msg["To"] = cfg.smtp_to
        msg.set_content(body)
        try:
            tls_context = ssl.create_default_context()
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=cfg.http_timeout_seconds) as client:
                client.starttls(context=tls_context)
                if cfg.smtp_user and cfg.smtp_password:
                    client.login(cfg.smtp_user, cfg.smtp_password)
                client.send_message(msg)
            return True
        except (OSError, smtplib.SMTPException) as exc:
            logger.warning("Alert email delivery failed: %s", exc)
            return False

    def _build_channel_requests(self, alert: AlertNotification, effective_severity: str) -> tuple[str, dict[str, Any]]:
        text = (
            f"[{effective_severity}] AppSec Sentinel: {alert.attack_type} ({alert.rule_id}) "
            f"from {alert.source_ip} on {alert.endpoint} — {alert.summary}"
        )
        cfg = self.config
        plan: dict[str, Any] = {}
        if cfg.slack_webhook_url:
            plan["slack"] = (cfg.slack_webhook_url, {"text": text}, None)
        if cfg.telegram_bot_token and cfg.telegram_chat_id:
            tg_url = f"https://api.telegram.org/bot{cfg.telegram_bot_token}/sendMessage"
            plan["telegram"] = (
                tg_url,
                {"chat_id": cfg.telegram_chat_id, "text": text, "disable_web_page_preview": True},
                None,
            )
        if cfg.webhook_url:
            payload = {
                "event_code": alert.event_code,
                "attack_type": alert.attack_type,
                "severity": effective_severity,
                "source_ip": alert.source_ip,
                "endpoint": alert.endpoint,
                "rule_id": alert.rule_id,
                "summary": alert.summary,
                "metadata": alert.metadata,
            }
            headers: dict[str, str] = {}
            if cfg.webhook_secret:
                headers["X-Sentinel-Signature"] = sign_webhook_payload(
                    cfg.webhook_secret,
                    json.dumps(payload).encode("utf-8"),
                )
            plan["webhook"] = (cfg.webhook_url, payload, headers)
        return text, plan

    async def dispatch_async(self, alert: AlertNotification, *, now: float | None = None) -> dict[str, bool]:
        """Non-blocking alert fan-out for FastAPI async handlers."""
        should_send, effective_severity = self.prepare(alert, now=now)
        if not should_send:
            return {}
        text, plan = self._build_channel_requests(alert, effective_severity)
        results: dict[str, bool] = {}
        for channel, (url, payload, headers) in plan.items():
            results[channel] = await self._post_json_async(url, payload, headers=headers)
        cfg = self.config
        if cfg.smtp_host and cfg.smtp_from and cfg.smtp_to:
            results["email"] = await asyncio.to_thread(
                self._send_email,
                f"[{effective_severity}] AppSec Sentinel Alert: {alert.attack_type}",
                text,
            )
        return results

    def dispatch(self, alert: AlertNotification, *, now: float | None = None) -> dict[str, bool]:
        should_send, effective_severity = self.prepare(alert, now=now)
        if not should_send:
            return {}
        text, plan = self._build_channel_requests(alert, effective_severity)
        results: dict[str, bool] = {}
        for channel, (url, payload, headers) in plan.items():
            results[channel] = self._post_json(url, payload, headers=headers)
        cfg = self.config
        if cfg.smtp_host and cfg.smtp_from and cfg.smtp_to:
            results["email"] = self._send_email(
                subject=f"[{effective_severity}] AppSec Sentinel Alert: {alert.attack_type}",
                body=text,
            )
        return results
