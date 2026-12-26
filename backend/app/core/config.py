import base64
import binascii
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from pydantic import Field, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

INSECURE_PLACEHOLDERS = {
    "",
    "admin",
    "123456",
    "password",
    "changeme",
    "sentinel_dev_password",
    "replace_me",
}

_PRIVATE_FALLBACK_DIR: Path | None = None


def _resolve_dev_secrets_path() -> Path:
    override = (os.getenv("SENTINEL_DEV_SECRETS_FILE") or "").strip()
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / ".data" / "dev-secrets.json"


def _resolve_private_fallback_secrets_path() -> Path:
    """Return a user-private fallback path (0700 dir) instead of shared /tmp."""
    global _PRIVATE_FALLBACK_DIR
    cache_home = (os.getenv("XDG_CACHE_HOME") or "").strip()
    base_dir = Path(cache_home) / "appsec-sentinel" if cache_home else Path.home() / ".cache" / "appsec-sentinel"
    try:
        base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(base_dir, 0o700)
        return base_dir / "dev-secrets.json"
    except OSError:
        if _PRIVATE_FALLBACK_DIR is None:
            _PRIVATE_FALLBACK_DIR = Path(tempfile.mkdtemp(prefix="appsec-sentinel-dev-"))
            os.chmod(_PRIVATE_FALLBACK_DIR, 0o700)
        return _PRIVATE_FALLBACK_DIR / "dev-secrets.json"


def _is_valid_fernet_key(raw_key: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(raw_key.encode("ascii"))) == 32
    except (ValueError, UnicodeEncodeError, binascii.Error):
        return False


def _get_or_create_dev_secret(field: str, app_env: str = "development") -> str:
    if app_env.strip().lower() == "production":
        raise RuntimeError(
            f"Production startup aborted: refusing to generate or read dev secret for '{field}'."
        )
    target = _resolve_dev_secrets_path()
    candidates = [target]
    if not (os.getenv("SENTINEL_DEV_SECRETS_FILE") or "").strip():
        candidates.append(_resolve_private_fallback_secrets_path())

    for candidate in candidates:
        lock_fd: int | None = None
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(candidate.parent, 0o700)
            except OSError:
                pass
            lock_path = candidate.with_suffix(".lock")
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                data: dict[str, str] = {}
                if candidate.exists():
                    try:
                        loaded = json.loads(candidate.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            data = {str(k): str(v) for k, v in loaded.items() if isinstance(v, str)}
                    except (OSError, ValueError):
                        data = {}

                changed = False
                if len(data.get("soc_token_secret", "")) < 32:
                    data["soc_token_secret"] = secrets.token_urlsafe(32)
                    changed = True
                if len(data.get("fim_agent_token", "")) < 16:
                    data["fim_agent_token"] = secrets.token_urlsafe(24)
                    changed = True
                if not _is_valid_fernet_key(data.get("totp_encryption_key", "")):
                    data["totp_encryption_key"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
                    changed = True

                if changed or not candidate.exists():
                    tmp_path = candidate.with_suffix(".tmp")
                    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(data, fh, indent=2)
                    os.chmod(tmp_path, 0o600)
                    os.replace(tmp_path, candidate)
                    os.chmod(candidate, 0o600)
                return data[field]
            finally:
                if fcntl is not None and lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                if lock_fd is not None:
                    os.close(lock_fd)
        except OSError:
            continue

    if field == "soc_token_secret":
        return secrets.token_urlsafe(32)
    if field == "fim_agent_token":
        return secrets.token_urlsafe(24)
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "AppSec Sentinel"
    app_env: str = "production"
    database_url: str = "postgresql+asyncpg://sentinel:sentinel_dev_password@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"
    nginx_blocklist_path: str = "/etc/nginx/blocklist/blocked_ips.conf"
    enable_iptables: bool = False
    default_whitelist: list[str] = ["127.0.0.1", "::1"]
    fim_watch_paths: list[str] = ["/app/app/core"]
    fim_ignore_patterns: list[str] = ["blocked_ips.conf", "*.tmp", "*.swp", "*.pyc", "*~", "__pycache__"]
    ddos_excluded_paths: list[str] = ["/api/v1/health"]
    cors_allowed_origins: list[str] = ["http://localhost:3000"]

    # Cấu hình bảo mật, TLS & xác thực
    soc_admin_password: str = ""
    soc_token_secret: str = Field(default="", validate_default=True)
    soc_token_secret_previous: str = ""
    soc_token_key_id: str = "current"
    fim_agent_token: str = Field(default="", validate_default=True)
    metrics_token: str = ""
    bff_service_token: str = ""
    bff_service_token_previous: str = ""
    bff_key_id: str = "current"
    bff_previous_key_id: str = "previous"
    totp_encryption_key: str = Field(default="", validate_default=True)
    totp_encryption_keys_previous: list[str] = []
    trusted_proxies: list[str] = []
    require_https_in_production: bool = True
    tls_terminated_by_proxy: bool = True
    ssl_cert_path: str = "/etc/nginx/certs/tls.crt"
    ssl_key_path: str = "/etc/nginx/certs/tls.key"
    max_body_bytes: int = 262144
    waf_max_scan_bytes: int = 262144
    max_ws_connections: int = 200
    auth_rate_limit_per_min: int = 20
    auth_rate_limit_per_user_per_min: int = 10
    fim_alert_rate_limit_per_min: int = 120
    log_format: str = "text"
    vuln_scan_timeout_seconds: int = 120
    require_2fa: bool | None = None
    admin_2fa_bootstrap_required: bool | None = None
    fail_closed_on_redis_error: bool | None = None
    block_deeply_nested_json: bool = True
    fail_closed_on_waf_error: bool = False
    account_lockout_threshold: int = 5
    account_lockout_minutes: int = 15
    known_good_ip_ttl_hours: int = 24

    # Chính sách giới hạn lưu trữ tránh phình CSDL
    event_retention_days: int = 30
    max_attack_events: int = 5000
    audit_retention_days: int = 180
    max_audit_logs: int = 50000
    max_fim_baselines: int = 1000
    internal_api_url: str = "http://127.0.0.1:8000"

    # Lớp phát hiện ML bổ sung cạnh bộ luật (mặc định tắt & chỉ cảnh báo, không tự chặn IP)
    ml_enabled: bool = False
    ml_model_path: str = "models/payload_clf.joblib"
    ml_model_sha256: str = ""
    ml_block_threshold: float = 0.98
    ml_review_threshold: float = 0.68
    ml_mode: str = "detect_only"
    ml_max_payload_chars: int = 4096

    def model_post_init(self, __context: Any) -> None:
        is_prod = self.app_env.strip().lower() == "production"
        if self.require_2fa is None:
            object.__setattr__(self, "require_2fa", is_prod)
        if self.admin_2fa_bootstrap_required is None:
            object.__setattr__(self, "admin_2fa_bootstrap_required", is_prod)
        if self.fail_closed_on_redis_error is None:
            object.__setattr__(self, "fail_closed_on_redis_error", is_prod)
        cleaned_ml_mode = (self.ml_mode or "detect_only").strip().lower()
        if cleaned_ml_mode not in ("detect_only", "enforce"):
            raise ValueError("ML_MODE phải là 'detect_only' hoặc 'enforce'.")
        object.__setattr__(self, "ml_mode", cleaned_ml_mode)
        if not (0.0 <= self.ml_review_threshold <= self.ml_block_threshold <= 1.0):
            raise ValueError("Ngưỡng ML phải thỏa mãn 0.0 <= ML_REVIEW_THRESHOLD <= ML_BLOCK_THRESHOLD <= 1.0.")

    @field_validator(
        "default_whitelist",
        "fim_watch_paths",
        "fim_ignore_patterns",
        "ddos_excluded_paths",
        "cors_allowed_origins",
        "trusted_proxies",
        "totp_encryption_keys_previous",
        mode="before",
    )
    @classmethod
    def _parse_list_setting(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        return [str(item).strip() for item in parsed if str(item).strip()]
                except json.JSONDecodeError:
                    pass
            return [part.strip() for part in raw.split(",") if part.strip()]
        raise ValueError("Danh sách cấu hình không hợp lệ")

    @field_validator("soc_token_secret")
    @classmethod
    def _validate_soc_token_secret(cls, value: str, info: ValidationInfo) -> str:
        cleaned = (value or "").strip()
        app_env = str((info.data or {}).get("app_env", "production")).strip().lower()
        if not cleaned:
            if app_env == "production":
                raise ValueError("SOC_TOKEN_SECRET bắt buộc phải cấu hình trong môi trường production.")
            return _get_or_create_dev_secret("soc_token_secret", app_env=app_env)
        if app_env == "production" and (cleaned in INSECURE_PLACEHOLDERS or len(cleaned) < 32):
            raise ValueError("SOC_TOKEN_SECRET phải dài ít nhất 32 ký tự và không dùng giá trị mẫu.")
        return cleaned

    @field_validator("fim_agent_token")
    @classmethod
    def _validate_fim_agent_token(cls, value: str, info: ValidationInfo) -> str:
        cleaned = (value or "").strip()
        app_env = str((info.data or {}).get("app_env", "production")).strip().lower()
        if not cleaned:
            if app_env == "production":
                raise ValueError("FIM_AGENT_TOKEN bắt buộc phải cấu hình trong môi trường production.")
            return _get_or_create_dev_secret("fim_agent_token", app_env=app_env)
        if app_env == "production" and (cleaned in INSECURE_PLACEHOLDERS or len(cleaned) < 16):
            raise ValueError("FIM_AGENT_TOKEN phải dài ít nhất 16 ký tự và không dùng giá trị mẫu.")
        return cleaned

    @field_validator("totp_encryption_key")
    @classmethod
    def _validate_totp_encryption_key(cls, value: str, info: ValidationInfo) -> str:
        cleaned = (value or "").strip()
        app_env = str((info.data or {}).get("app_env", "production")).strip().lower()
        if not cleaned:
            if app_env == "production":
                raise ValueError("TOTP_ENCRYPTION_KEY bắt buộc phải cấu hình (Fernet key 32 bytes base64) trong môi trường production.")
            return _get_or_create_dev_secret("totp_encryption_key", app_env=app_env)
        try:
            raw = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
            raise ValueError("TOTP_ENCRYPTION_KEY phải là chuỗi Fernet base64 urlsafe hợp lệ (32 bytes).") from exc
        if len(raw) != 32:
            raise ValueError("TOTP_ENCRYPTION_KEY phải giải mã đúng 32 bytes.")
        return cleaned

    @field_validator("totp_encryption_keys_previous")
    @classmethod
    def _validate_totp_encryption_keys_previous(cls, value: list[str]) -> list[str]:
        validated: list[str] = []
        for item in value:
            cleaned = (item or "").strip()
            if not cleaned:
                continue
            try:
                raw = base64.urlsafe_b64decode(cleaned.encode("ascii"))
            except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
                raise ValueError("Mỗi khóa trong TOTP_ENCRYPTION_KEYS_PREVIOUS phải là chuỗi Fernet base64 urlsafe hợp lệ (32 bytes).") from exc
            if len(raw) != 32:
                raise ValueError("Mỗi khóa trong TOTP_ENCRYPTION_KEYS_PREVIOUS phải giải mã đúng 32 bytes.")
            validated.append(cleaned)
        return validated

    def validate_startup_security(self) -> None:
        if self.app_env.strip().lower() == "production":
            if self.soc_admin_password.strip() in INSECURE_PLACEHOLDERS or len(self.soc_admin_password.strip()) < 10:
                raise RuntimeError(
                    "Production startup aborted: SOC_ADMIN_PASSWORD must be configured with at least 10 characters and cannot use sample defaults."
                )
            if not self.soc_token_secret or len(self.soc_token_secret.strip()) < 32:
                raise RuntimeError(
                    "Production startup aborted: SOC_TOKEN_SECRET must be configured (>= 32 characters)."
                )
            if self.fim_agent_token.strip() in INSECURE_PLACEHOLDERS or len(self.fim_agent_token.strip()) < 16:
                raise RuntimeError(
                    "Production startup aborted: FIM_AGENT_TOKEN must be explicitly configured (>= 16 characters)."
                )
            if (
                not self.metrics_token.strip()
                or self.metrics_token.strip() in INSECURE_PLACEHOLDERS
                or len(self.metrics_token.strip()) < 16
            ):
                raise RuntimeError(
                    "Production startup aborted: METRICS_TOKEN must be explicitly configured (>= 16 characters, non-default)."
                )
            if (
                not self.bff_service_token.strip()
                or self.bff_service_token.strip() in INSECURE_PLACEHOLDERS
                or len(self.bff_service_token.strip()) < 16
            ):
                raise RuntimeError(
                    "Production startup aborted: BFF_SERVICE_TOKEN must be explicitly configured (>= 16 characters, non-default)."
                )
            if self.bff_service_token_previous.strip() and (
                self.bff_service_token_previous.strip() in INSECURE_PLACEHOLDERS
                or len(self.bff_service_token_previous.strip()) < 16
            ):
                raise RuntimeError(
                    "Production startup aborted: BFF_SERVICE_TOKEN_PREVIOUS must be >= 16 characters and non-default when configured."
                )
            if not self.totp_encryption_key.strip():
                raise RuntimeError(
                    "Production startup aborted: TOTP_ENCRYPTION_KEY must be configured (32-byte URL-safe base64 Fernet key)."
                )
            if "sentinel_dev_password" in self.database_url or "sentinel_dev_password" in self.redis_url:
                raise RuntimeError(
                    "Production startup aborted: sample database/Redis passwords are forbidden in production."
                )
            if self.require_https_in_production and not self.trusted_proxies and not self.tls_terminated_by_proxy:
                raise RuntimeError(
                    "Production startup aborted: TRUSTED_PROXIES or direct TLS must be configured in production."
                )
            if self.require_https_in_production and self.tls_terminated_by_proxy and not self.trusted_proxies:
                raise RuntimeError(
                    "Production startup aborted: TRUSTED_PROXIES must be explicitly configured to trust HTTPS termination proxy headers."
                )
            if not self.require_2fa:
                import logging

                logging.getLogger("appsec.config").warning(
                    "SECURITY WARNING: REQUIRE_2FA=false explicitly overrides the secure production default (true)."
                )
            if not self.fail_closed_on_redis_error:
                import logging

                logging.getLogger("appsec.config").warning(
                    "SECURITY WARNING: FAIL_CLOSED_ON_REDIS_ERROR=false explicitly overrides the secure production default (true)."
                )


settings = Settings()

