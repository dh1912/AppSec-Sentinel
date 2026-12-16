from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "AppSec Sentinel"
    database_url: str = "postgresql+asyncpg://sentinel:sentinel_dev_password@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"
    nginx_blocklist_path: str = "/etc/nginx/conf.d/blocked_ips.conf"
    enable_iptables: bool = False
    default_whitelist: list[str] = ["127.0.0.1", "10.0.0.10"]
    fim_watch_paths: list[str] = ["/etc/nginx/conf.d", "/app/app/core"]
    cors_allowed_origins: list[str] = ["http://localhost:3000"]

    class Config:
        env_file = ".env"


settings = Settings()
