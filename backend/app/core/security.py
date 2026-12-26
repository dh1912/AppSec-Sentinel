import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import posixpath
import re
import secrets
import struct
import time
from typing import Any, Iterable
from urllib.parse import quote, unquote

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

pyotp: Any | None
try:
    import pyotp as _pyotp

    pyotp = _pyotp
except ImportError:
    pyotp = None

VALID_RBAC_ROLES = frozenset({"viewer", "analyst", "admin"})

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
    except (ValueError, binascii.Error, UnicodeEncodeError):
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


DEFAULT_API_TOKEN_ISSUER = "appsec-sentinel-api"
DEFAULT_API_TOKEN_AUDIENCE = "appsec-sentinel-api"


def create_bearer_token(
    subject: str,
    secret: str,
    ttl_seconds: int = 28800,
    *,
    role: str,
    key_id: str = "current",
    issuer: str = DEFAULT_API_TOKEN_ISSUER,
    audience: str = DEFAULT_API_TOKEN_AUDIENCE,
    token_version: int = 1,
    scope: str | None = None,
) -> str:
    if role not in VALID_RBAC_ROLES:
        raise ValueError(f"Vai trò RBAC không hợp lệ: {role}")
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "iss": issuer,
        "aud": audience,
        "kid": key_id or "current",
        "ver": int(token_version),
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    if scope:
        payload["scope"] = scope
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(signature)}"


def verify_bearer_token(
    token: str,
    secret: str,
    *,
    previous_secrets: Iterable[str] | None = None,
    expected_issuer: str = DEFAULT_API_TOKEN_ISSUER,
    expected_audience: str = DEFAULT_API_TOKEN_AUDIENCE,
) -> dict | None:
    if not token or "." not in token or not secret:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    encoded_payload, sig_b64 = parts
    try:
        provided_sig = _b64url_decode(sig_b64)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return None

    candidates = [secret]
    if previous_secrets:
        candidates.extend(s for s in previous_secrets if isinstance(s, str) and s.strip())

    sig_valid = False
    for cand in candidates:
        expected_sig = hmac.new(
            cand.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if hmac.compare_digest(provided_sig, expected_sig):
            sig_valid = True
            break
    if not sig_valid:
        return None

    try:
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) <= int(time.time()):
        return None
    if expected_issuer and payload.get("iss") != expected_issuer:
        return None
    if expected_audience and payload.get("aud") != expected_audience:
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


def encrypt_totp_secret(secret: str, encryption_key: str) -> str:
    """Mã hóa bí mật TOTP bằng Fernet trước khi lưu xuống PostgreSQL."""
    if not secret or not encryption_key:
        raise ValueError("Thiếu TOTP secret hoặc TOTP_ENCRYPTION_KEY để mã hóa.")
    fernet = Fernet(encryption_key.encode("ascii"))
    return fernet.encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret_with_rotation(
    stored_token: str,
    encryption_key: str,
    previous_keys: Iterable[str] = (),
) -> tuple[str, bool]:
    """Giải mã bí mật TOTP bằng khóa chính hoặc danh sách khóa cũ (MultiFernet); trả về (plaintext, needs_reencrypt)."""
    if not stored_token or not encryption_key:
        raise ValueError("Thiếu TOTP token hoặc TOTP_ENCRYPTION_KEY.")
    primary = Fernet(encryption_key.encode("ascii"))
    try:
        return primary.decrypt(stored_token.encode("utf-8")).decode("utf-8"), False
    except InvalidToken:
        prev_fernets = [Fernet(k.strip().encode("ascii")) for k in previous_keys if isinstance(k, str) and k.strip()]
        if not prev_fernets:
            raise ValueError("Không thể giải mã bí mật TOTP (sai khóa hoặc dữ liệu bị sửa đổi).")
        mf = MultiFernet([primary, *prev_fernets])
        try:
            plaintext = mf.decrypt(stored_token.encode("utf-8")).decode("utf-8")
            return plaintext, True
        except InvalidToken as exc:
            raise ValueError("Không thể giải mã bí mật TOTP (sai khóa hoặc dữ liệu bị sửa đổi).") from exc


def decrypt_totp_secret(
    stored_token: str,
    encryption_key: str,
    previous_keys: Iterable[str] = (),
) -> str:
    """Giải mã bí mật TOTP từ Fernet ciphertext; hỗ trợ xoay khóa cũ qua TOTP_ENCRYPTION_KEYS_PREVIOUS."""
    plaintext, _ = decrypt_totp_secret_with_rotation(stored_token, encryption_key, previous_keys)
    return plaintext


def generate_totp_secret() -> str:
    if pyotp is not None:
        return str(pyotp.random_base32())
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, account_name: str, issuer: str = "AppSec Sentinel") -> str:
    if pyotp is not None:
        return str(pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=issuer))
    label = quote(f"{issuer}:{account_name}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _compute_totp_at(secret: str, counter: int) -> str:
    normalized = secret.strip().upper().replace(" ", "")
    padding = "=" * (-len(normalized) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def verify_totp_code_with_step(
    secret: str,
    code: str,
    window: int = 1,
    for_time: int | None = None,
) -> tuple[bool, int | None]:
    clean_code = (code or "").strip()
    if not secret or not re.fullmatch(r"[0-9]{6}", clean_code):
        return False, None
    ts = int(for_time if for_time is not None else time.time())
    current_step = ts // 30
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        try:
            expected = _compute_totp_at(secret, step)
        except (ValueError, binascii.Error, struct.error):
            return False, None
        if hmac.compare_digest(clean_code.encode("utf-8"), expected.encode("utf-8")):
            return True, step
    return False, None


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    for_time: int | None = None,
) -> bool:
    ok, _ = verify_totp_code_with_step(secret, code, window=window, for_time=for_time)
    return ok


def generate_recovery_codes(count: int = 8) -> tuple[list[str], str]:
    """Sinh tập mã khôi phục một lần và trả về (plaintext_list, json_hashes)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain_codes: list[str] = []
    hashed_records: list[dict[str, str]] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(12))
        formatted = f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}"
        plain_codes.append(formatted)
        salt_b64, hash_b64 = hash_password(raw)
        hashed_records.append({"salt": salt_b64, "hash": hash_b64})
    return plain_codes, json.dumps(hashed_records)


def verify_and_consume_recovery_code(stored_json: str, candidate_code: str) -> tuple[bool, str]:
    """Kiểm tra mã khôi phục một lần (không phân biệt dấu '-') và xóa ngay khi khớp."""
    normalized = re.sub(r"[^A-Z0-9]", "", (candidate_code or "").strip().upper())
    if len(normalized) < 8:
        return False, stored_json or "[]"
    try:
        records = json.loads(stored_json or "[]")
    except (json.JSONDecodeError, ValueError, TypeError):
        return False, "[]"
    if not isinstance(records, list):
        return False, "[]"
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        salt_b64 = str(rec.get("salt", ""))
        hash_b64 = str(rec.get("hash", ""))
        if salt_b64 and hash_b64 and verify_password(normalized, salt_b64, hash_b64):
            remaining = records[:idx] + records[idx + 1 :]
            return True, json.dumps(remaining)
    return False, json.dumps(records)


_BFF_HKDF_SALT = b"appsec-sentinel-bff-salt-v1"
_BFF_HKDF_INFO = b"appsec-sentinel-bff-hmac-v1"


def derive_bff_hmac_key(service_token: str) -> bytes:
    """Suy ra khóa HMAC-SHA256 32 bytes riêng biệt từ BFF_SERVICE_TOKEN bằng HKDF-SHA256 (RFC 5869)."""
    prk = hmac.new(_BFF_HKDF_SALT, service_token.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(prk, _BFF_HKDF_INFO + b"\x01", hashlib.sha256).digest()


def _decode_utf8_percent_strict(raw: str) -> str:
    """Decode %XX UTF-8 sequences strictly; keep input unchanged on malformed percent or invalid UTF-8."""
    try:
        return unquote(raw, encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, ValueError):
        return raw


def canonicalize_request_target(raw_path: str, raw_query: str = "") -> str:
    """Chuẩn hóa đường dẫn và query string (RFC 3986, sắp xếp theo khóa) đồng bộ giữa Express BFF và FastAPI."""
    clean_path, _, embedded_query = (raw_path or "/").partition("?")
    effective_query = raw_query if raw_query else embedded_query
    decoded_path = "/".join(_decode_utf8_percent_strict(seg) for seg in clean_path.split("/"))
    prefixed = decoded_path if decoded_path.startswith("/") else f"/{decoded_path}"
    norm_path = posixpath.normpath(prefixed)
    while "//" in norm_path:
        norm_path = norm_path.replace("//", "/")
    if not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    if norm_path != "/" and norm_path.endswith("/"):
        norm_path = norm_path.rstrip("/")
    if not effective_query:
        return norm_path
    pairs: list[tuple[str, str]] = []
    for part in effective_query.split("&"):
        if not part:
            continue
        if "=" in part:
            raw_k, raw_v = part.split("=", 1)
        else:
            raw_k, raw_v = part, ""
        k = _decode_utf8_percent_strict(raw_k.replace("+", " "))
        v = _decode_utf8_percent_strict(raw_v.replace("+", " "))
        pairs.append((k, v))
    if not pairs:
        return norm_path
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    encoded = "&".join(f"{quote(k, safe='-._~')}={quote(v, safe='-._~')}" for k, v in pairs)
    return f"{norm_path}?{encoded}"


def sign_bff_request(
    service_token: str,
    method: str,
    path_with_query: str,
    body_sha256_hex: str,
    timestamp: int,
    nonce: str,
    acting_user: str,
    acting_role: str,
    key_id: str,
    acting_ver: int | str = 1,
) -> str:
    raw_path, _, raw_query = path_with_query.partition("?")
    canonical_target = canonicalize_request_target(raw_path, raw_query)
    canonical_msg = "\n".join(
        [
            method.strip().upper(),
            canonical_target,
            body_sha256_hex.strip().lower(),
            str(timestamp),
            nonce.strip().lower(),
            acting_user.strip(),
            acting_role.strip(),
            str(acting_ver).strip(),
            key_id.strip(),
        ]
    ).encode("utf-8")
    return hmac.new(derive_bff_hmac_key(service_token), canonical_msg, hashlib.sha256).hexdigest()


def verify_bff_request_signature(
    service_token: str,
    method: str,
    path: str,
    query_string: str,
    body_sha256_hex: str,
    key_id: str | None,
    timestamp_raw: str | None,
    nonce: str | None,
    acting_user: str | None,
    acting_role: str | None,
    signature: str | None,
    max_skew_seconds: int = 30,
    now_ts: int | None = None,
    acting_ver: str | None = None,
) -> tuple[str, str, int, str, str] | None:
    if not all(
        isinstance(val, str) and bool(val.strip())
        for val in (
            service_token,
            method,
            path,
            body_sha256_hex,
            key_id,
            timestamp_raw,
            nonce,
            acting_user,
            acting_role,
            acting_ver,
            signature,
        )
    ):
        return None
    assert (
        key_id is not None
        and timestamp_raw is not None
        and nonce is not None
        and acting_user is not None
        and acting_role is not None
        and acting_ver is not None
        and signature is not None
    )
    clean_user = acting_user.strip()
    clean_role = acting_role.strip()
    clean_ver = acting_ver.strip()
    clean_nonce = nonce.strip().lower()
    clean_key_id = key_id.strip()
    if (
        not re.fullmatch(r"\.*[a-zA-Z0-9_-][a-zA-Z0-9._-]*", clean_user)
        or len(clean_user) > 64
        or clean_role not in VALID_RBAC_ROLES
    ):
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,9}", clean_ver):
        return None
    if not re.fullmatch(r"[0-9a-f]{16,64}", clean_nonce):
        return None
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", clean_key_id):
        return None
    try:
        ts_int = int(timestamp_raw.strip())
        ver_int = int(clean_ver)
    except ValueError:
        return None
    current_ts = int(now_ts if now_ts is not None else time.time())
    if abs(current_ts - ts_int) > max_skew_seconds:
        return None
    canonical_target = canonicalize_request_target(path, query_string)
    expected_sig = sign_bff_request(
        service_token=service_token,
        method=method,
        path_with_query=canonical_target,
        body_sha256_hex=body_sha256_hex,
        timestamp=ts_int,
        nonce=clean_nonce,
        acting_user=clean_user,
        acting_role=clean_role,
        key_id=clean_key_id,
        acting_ver=ver_int,
    )
    if not hmac.compare_digest(
        signature.strip().lower().encode("utf-8"),
        expected_sig.lower().encode("utf-8"),
    ):
        return None
    return clean_user, clean_role, ver_int, clean_nonce, clean_key_id


