"""Compatibility shim after splitting security regressions into thematic modules.

All tests now live in:
- test_auth_totp.py
- test_bff_signing.py
- test_firewall_enforcer.py
- test_middleware_detector.py
- test_docker_nginx_hardening.py
- test_fim_vuln_db.py

Shared stubs and base test case live in security_harness.py and conftest.py.
"""

from security_harness import _install_missing_dependency_stubs  # noqa: F401
