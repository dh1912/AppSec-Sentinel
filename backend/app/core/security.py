import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from typing import Iterable

SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"((?:Bearer|Basic|Token)\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    (
        re.compile(
            r'("(?:password|passwd|pwd|pass|secret|client_secret|private_key|token|access_token|refresh_token|id_token|auth_token|api_key|apikey|x-api-key|authorization|jwt|session_id|sessionid)"\s*:\s*")[^"]*(")',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(
            r"((?:^|[?&\s;,])(?:password|passwd|pwd|pass|secret|client_secret|private_key|token|access_token|refresh_token|id_token|auth_token|auth|api[_-]?key|apikey|x-api-key|authorization|jwt|session[_-]?id|sessionid)(?:=|%3d))([^&\s#]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(postgresql(?:\+\w+)?://[^:\s]+:)[^@\s]+(@)", re.IGNORECASE),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(r"(redis://(?::|[^:\s]+:))[^@\s]+(@)", re.IGNORECASE),
        r"\1[REDACTED]\2",
    ),
]


def redact_sensitive_text(raw: str) -> str:
    """Che token, mật khẩu, API key và chuỗi kết nối bí mật trong URL/payload trước khi lưu CSDL hoặc ghi log."""
    masked = raw
    for pattern, replacement in SENSITIVE_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    raw_salt = salt if salt is not None else secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=raw_salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return base64.b64encode(raw_salt).decode("ascii"), base64.b64encode(derived).decode("ascii")


def verify_password(password: str, salt_b64: str, hash_b64: str) -> bool:
    try:
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(hash_b64.encode("ascii"))
    except Exception:
        return False
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return hmac.compare_digest(derived, expected)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode((raw + padding).encode("ascii"))


def create_bearer_token(subject: str, secret: str, ttl_seconds: int = 28800) -> str:
    payload = {
        "sub": subject,
        "iat": int(time.time()),
        "exp": int(time.time()) + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(signature)}"


def verify_bearer_token(token: str, secret: str) -> dict | None:
    if not token or "." not in token or not secret:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    encoded_payload, sig_b64 = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        provided_sig = _b64url_decode(sig_b64)
    except Exception:
        return None
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    try:
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) <= int(time.time()):
        return None
    return payload


def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(raw.strip())
    except ValueError:
        return None


def _is_trusted_proxy(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    trusted_networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    return any(ip_obj in net for net in trusted_networks)


def parse_trusted_networks(
    cidrs: Iterable[str],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in cidrs:
        clean = item.strip()
        if not clean:
            continue
        try:
            nets.append(ipaddress.ip_network(clean, strict=False))
        except ValueError:
            continue
    return nets


def resolve_trusted_client_ip(
    peer_ip: str | None,
    x_forwarded_for: str | None,
    x_real_ip: str | None,
    trusted_cidrs: Iterable[str],
) -> str:
    """Chỉ tin X-Forwarded-For / X-Real-IP khi kết nối đến trực tiếp từ proxy tin cậy."""
    peer_obj = _parse_ip(peer_ip or "")
    if peer_obj is None:
        return "127.0.0.1"

    trusted_nets = parse_trusted_networks(trusted_cidrs)
    if not _is_trusted_proxy(peer_obj, trusted_nets):
        return str(peer_obj)

    if x_forwarded_for:
        hops = [part.strip() for part in x_forwarded_for.split(",") if part.strip()]
        for hop in reversed(hops):
            hop_obj = _parse_ip(hop)
            if hop_obj is None:
                return str(peer_obj)
            if not _is_trusted_proxy(hop_obj, trusted_nets):
                return str(hop_obj)
        if hops:
            first_obj = _parse_ip(hops[0])
            if first_obj is not None:
                return str(first_obj)

    if x_real_ip:
        real_obj = _parse_ip(x_real_ip)
        if real_obj is not None:
            return str(real_obj)

    return str(peer_obj)


def is_trusted_proxy_ip(ip_str: str | None, trusted_cidrs: Iterable[str]) -> bool:
    ip_obj = _parse_ip(ip_str or "")
    if ip_obj is None:
        return False
    trusted_nets = parse_trusted_networks(trusted_cidrs)
    return _is_trusted_proxy(ip_obj, trusted_nets)


def is_request_https(
    scheme: str | None,
    peer_ip: str | None,
    x_forwarded_proto: str | None,
    trusted_cidrs: Iterable[str],
) -> bool:
    """Xác minh request đi qua HTTPS trực tiếp hoặc qua proxy tin cậy chuyển X-Forwarded-Proto=https."""
    if (scheme or "").lower() == "https":
        return True
    if not x_forwarded_proto:
        return False
    if not is_trusted_proxy_ip(peer_ip, trusted_cidrs):
        return False
    proto = x_forwarded_proto.split(",")[0].strip().lower()
    return proto == "https"
