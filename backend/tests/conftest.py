"""Shared pytest/unittest fixtures and global state isolation for AppSec Sentinel backend tests."""

from __future__ import annotations

import os

os.environ.setdefault("APP_ENV", "development")


def reset_global_test_state() -> None:
    """Clear all module-level caches, throttles, and fallback buckets between tests."""
    try:
        from app.engine.detector import invalidate_rules_cache

        invalidate_rules_cache()
    except ImportError:
        pass

    try:
        from app.middleware.http_collector import _WAF_ERROR_EVENT_LAST

        _WAF_ERROR_EVENT_LAST.clear()
    except ImportError:
        pass

    try:
        import app.main as app_main

        for attr in (
            "_SECURITY_EVENT_THROTTLE",
            "active_websockets",
            "ws_tickets_fallback",
            "revoked_tokens_fallback",
            "auth_attempts_fallback",
            "login_failures_fallback",
            "account_lockouts_fallback",
            "account_strikes_fallback",
            "audit_login_throttle_fallback",
            "audit_login_suppressed_fallback",
        ):
            container = getattr(app_main, attr, None)
            if container is not None and hasattr(container, "clear"):
                container.clear()
    except ImportError:
        pass

    try:
        import app.deps as app_deps

        for attr in (
            "_SECURITY_EVENT_THROTTLE",
            "active_websockets",
            "ws_tickets_fallback",
            "revoked_tokens_fallback",
            "auth_attempts_fallback",
            "auth_user_attempts_fallback",
            "login_failures_fallback",
            "account_lockouts_fallback",
            "account_strikes_fallback",
            "audit_login_throttle_fallback",
            "audit_login_suppressed_fallback",
        ):
            container = getattr(app_deps, attr, None)
            if container is not None and hasattr(container, "clear"):
                container.clear()
    except ImportError:
        pass

    try:
        from app.core.observability import metrics

        metrics.reset()
    except ImportError:
        pass

    import logging

    logging.disable(logging.NOTSET)
    for name, logger_obj in list(logging.root.manager.loggerDict.items()):
        if (name == "appsec" or name.startswith("appsec.")) and isinstance(logger_obj, logging.Logger):
            logger_obj.disabled = False
            logger_obj.propagate = True
            logger_obj.setLevel(logging.NOTSET)


try:
    import pytest

    @pytest.fixture(autouse=True)
    def _isolate_global_state():
        reset_global_test_state()
        yield
        reset_global_test_state()

except ImportError:  # pragma: no cover - stdlib unittest runner compatibility
    pass
