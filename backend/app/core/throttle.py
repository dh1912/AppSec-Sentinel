"""Bộ đệm TTL/LRU giới hạn kích thước cho throttle sự kiện bảo mật và lỗi WAF."""

from collections import OrderedDict
import time
from typing import Iterator


class BoundedTTLCache:
    """Bounded OrderedDict TTL/LRU cache avoiding dict.clear() reset attacks.

    Supports dict-like methods (get, clear, __len__, __contains__, __getitem__,
    __setitem__) while handling small time.monotonic() values (< ttl_seconds)
    correctly via explicit ``last is not None`` checks.
    """

    def __init__(self, maxsize: int = 2048, ttl_seconds: float = 30.0) -> None:
        if maxsize <= 0:
            raise ValueError("maxsize must be positive")
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be non-negative")
        self.maxsize = maxsize
        self.ttl_seconds = ttl_seconds
        self._data: OrderedDict[str, float] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        if self.ttl_seconds <= 0:
            return
        while self._data:
            oldest_key, oldest_ts = next(iter(self._data.items()))
            if now - oldest_ts >= self.ttl_seconds:
                self._data.pop(oldest_key, None)
            else:
                break

    def allow(self, key: str, now: float | None = None) -> bool:
        """Return True and record timestamp if key is not throttled; False otherwise."""
        current = time.monotonic() if now is None else now
        last = self._data.get(key)
        if last is not None and (current - last) < self.ttl_seconds:
            return False
        self._evict_expired(current)
        if key in self._data:
            self._data.move_to_end(key)
        elif len(self._data) >= self.maxsize:
            # Evict only the single oldest entry so flooding cannot reset fresh keys.
            self._data.popitem(last=False)
        self._data[key] = current
        return True

    def get(self, key: str, default: float | None = None) -> float | None:
        return self._data.get(key, default)

    def set(self, key: str, value: float) -> None:
        self[key] = value

    def clear(self) -> None:
        self._data.clear()

    def __getitem__(self, key: str) -> float:
        return self._data[key]

    def __setitem__(self, key: str, value: float) -> None:
        self._evict_expired(value)
        if key in self._data:
            self._data.move_to_end(key)
        elif len(self._data) >= self.maxsize:
            self._data.popitem(last=False)
        self._data[key] = value

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)
