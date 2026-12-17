import secrets
from pydantic import Field
from pydantic_settings import BaseSettings

INSECURE_PLACEHOLDERS = {
    "",
    "admin",
    "123456",
    "password",
    "changeme",
    "sentinel_dev_password",
    "replace_me",
}


class Settings(BaseSettings):
    app_name: str = "AppSec Sentinel"
    app_env: str = "development"
    database_url: str = "postgresql+asyncpg://sentinel:sentinel_dev_password@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"
    nginx_blocklist_path: str = "/etc/nginx/conf.d/blocked_ips.conf"
    enable_iptables: bool = False
    default_whitelist: list[str] = ["127.0.0.1", "10.0.0.10"]
    fim_watch_paths: list[str] = ["/etc/nginx/conf.d", "/app/app/core"]
    cors_allowed_origins: list[str] = ["http://localhost:3000"]

    # Cấu hình bảo mật, TLS & xác thực
    soc_admin_password: str = ""
    soc_token_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    fim_agent_token: str = Field(default_factory=lambda: secrets.token_urlsafe(24))
    trusted_proxies: list[str] = []
    require_https_in_production: bool = True
    tls_terminated_by_proxy: bool = True
    ssl_cert_path: str = "/etc/nginx/certs/tls.crt"
    ssl_key_path: str = "/etc/nginx/certs/tls.key"
    max_body_bytes: int = 262144
    auth_rate_limit_per_min: int = 20

    # Chính sách giới hạn lưu trữ tránh phình CSDL
    event_retention_days: int = 30
    max_attack_events: int = 5000
    max_fim_baselines: int = 1000

    class Config:
        env_file = ".env"

    def validate_startup_security(self) -> None:
        if self.app_env.strip().lower() == "production":
            if self.soc_admin_password.strip() in INSECURE_PLACEHOLDERS or len(self.soc_admin_password.strip()) < 10:
                raise RuntimeError(
                    "Production startup aborted: SOC_ADMIN_PASSWORD must be configured with at least 10 characters and cannot use sample defaults."
                )
            if "SOC_TOKEN_SECRET" not in self.model_fields_set and len(self.soc_token_secret) < 32:
                raise RuntimeError("Production startup aborted: SOC_TOKEN_SECRET must be explicitly configured.")
            if not self.soc_token_secret or len(self.soc_token_secret.strip()) < 32:
                raise RuntimeError(
                    "Production startup aborted: SOC_TOKEN_SECRET must be configured (>= 32 characters)."
                )
            if self.fim_agent_token.strip() in INSECURE_PLACEHOLDERS or len(self.fim_agent_token.strip()) < 16:
                raise RuntimeError(
                    "Production startup aborted: FIM_AGENT_TOKEN must be explicitly configured (>= 16 characters)."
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


settings = Settings()
