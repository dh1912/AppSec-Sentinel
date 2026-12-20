"""Shared runtime singletons (Redis client, DB session maker, FIM observer hook) without circular deps."""

from __future__ import annotations

import redis.asyncio as redis

from app.agent.fim_watcher import start_fim_observer
from app.core.config import settings
from app.core.db import AsyncSessionLocal

MAX_FALLBACK_RATE_BUCKETS = 4096
MAX_FALLBACK_TICKETS = 2048
MAX_FALLBACK_REVOKED = 4096

redis_client: redis.Redis = redis.from_url(settings.redis_url, decode_responses=True)

__all__ = [
    "AsyncSessionLocal",
    "MAX_FALLBACK_RATE_BUCKETS",
    "MAX_FALLBACK_REVOKED",
    "MAX_FALLBACK_TICKETS",
    "redis_client",
    "start_fim_observer",
]
