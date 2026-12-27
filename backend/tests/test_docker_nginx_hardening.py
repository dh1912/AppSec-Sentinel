"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    AttackEventModel,
    BACKEND_ROOT,
    BaseSecurityTestCase,
    BlockedIpModel,
    MagicMock,
    Settings,
    SystemFlagModel,
    WhitelistIpModel,
    _ScalarList,
    core_db,
    is_request_https,
    os,
    patch,
    settings,
    tempfile,
    types,
)


class DockerNginxHardeningRegressionTests(BaseSecurityTestCase):
    def test_production_startup_requires_tls_and_trusted_proxies(self):
        from cryptography.fernet import Fernet as _Fernet

        with self.assertRaises(ValueError):
            Settings(
                app_env="production",
                soc_admin_password="SuperStrongPassword!2026",
                soc_token_secret="a" * 40,
                fim_agent_token="b" * 24,
                database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
                redis_url="redis://:realprodredis@redis:6379/0",
                require_https_in_production=True,
                tls_terminated_by_proxy=True,
                trusted_proxies=["172.28.0.1/32"],
            )

        bad_tls = Settings(
            app_env="production",
            soc_admin_password="SuperStrongPassword!2026",
            soc_token_secret="a" * 40,
            fim_agent_token="b" * 24,
            totp_encryption_key=_Fernet.generate_key().decode("ascii"),
            database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
            redis_url="redis://:realprodredis@redis:6379/0",
            require_https_in_production=True,
            tls_terminated_by_proxy=True,
            trusted_proxies=[],
        )
        with self.assertRaises(RuntimeError):
            bad_tls.validate_startup_security()

        self.assertTrue(
            is_request_https("http", "172.20.0.10", "https", ["172.16.0.0/12"])
        )
        self.assertFalse(
            is_request_https("http", "203.0.113.5", "https", ["172.16.0.0/12"])
        )


    async def test_phase2_config_validators_alembic_indexes_advisory_lock_and_onetime_seed(self):
        # 1. Settings list parsing + secret validators + default whitelist cleanup
        dev_cfg = Settings(
            app_env="development",
            trusted_proxies="",
            cors_allowed_origins="http://localhost:3000, https://soc.local",
            default_whitelist='["127.0.0.1", "::1"]',
        )
        self.assertEqual(dev_cfg.trusted_proxies, [])
        self.assertEqual(dev_cfg.cors_allowed_origins, ["http://localhost:3000", "https://soc.local"])
        self.assertEqual(dev_cfg.default_whitelist, ["127.0.0.1", "::1"])
        self.assertNotIn("10.0.0.10", settings.default_whitelist)
        self.assertGreaterEqual(len(dev_cfg.soc_token_secret), 32)
        self.assertGreaterEqual(len(dev_cfg.fim_agent_token), 16)

        with self.assertRaises(ValueError):
            Settings(app_env="production", soc_token_secret="", fim_agent_token="b" * 24)
        with self.assertRaises(ValueError):
            Settings(app_env="production", soc_token_secret="a" * 40, fim_agent_token="")

        # 2. Composite & expiry indexes declared on models + Alembic baseline files present
        attack_idx_names = {getattr(item, "name", None) for item in AttackEventModel.__table_args__}
        blocked_idx_names = {getattr(item, "name", None) for item in BlockedIpModel.__table_args__}
        self.assertIn("ix_attack_events_type_occurred", attack_idx_names)
        self.assertIn("ix_blocked_ips_expires_at", blocked_idx_names)

        alembic_ini = BACKEND_ROOT / "alembic.ini"
        alembic_env = BACKEND_ROOT / "alembic" / "env.py"
        migration_0001 = BACKEND_ROOT / "alembic" / "versions" / "0001_initial_schema.py"
        self.assertTrue(alembic_ini.is_file())
        self.assertTrue(alembic_env.is_file())
        self.assertTrue(migration_0001.is_file())
        mig_text = migration_0001.read_text(encoding="utf-8")
        self.assertIn("ix_attack_events_type_occurred", mig_text)
        self.assertIn("ix_blocked_ips_expires_at", mig_text)
        self.assertIn("system_flags", mig_text)

        # 3. PostgreSQL advisory lock + one-time default whitelist seeding
        exec_sqls: list[str] = []
        fake_conn = MagicMock()
        fake_conn.dialect = types.SimpleNamespace(name="postgresql")
        fake_conn.run_sync = AsyncMock()

        async def _fake_exec_sql(sql: str):
            exec_sqls.append(sql)

        fake_conn.exec_driver_sql = _fake_exec_sql
        engine_ctx = MagicMock()
        engine_ctx.__aenter__ = AsyncMock(return_value=fake_conn)
        engine_ctx.__aexit__ = AsyncMock(return_value=False)

        fake_engine = MagicMock()
        fake_engine.begin = MagicMock(return_value=engine_ctx)

        # First run: flag missing -> seeds default_whitelist and saves SystemFlagModel
        added_first = []
        sess1 = MagicMock()
        sess1.execute = AsyncMock(return_value=_ScalarList([MagicMock()]))  # rules already present
        sess1.get = AsyncMock(return_value=None)
        sess1.add = lambda obj: added_first.append(obj)
        sess1.add_all = MagicMock()
        sess1.commit = AsyncMock()
        sess1_ctx = MagicMock()
        sess1_ctx.__aenter__ = AsyncMock(return_value=sess1)
        sess1_ctx.__aexit__ = AsyncMock(return_value=False)

        with (
            patch.object(core_db, "engine", fake_engine),
            patch.object(core_db, "AsyncSessionLocal", return_value=sess1_ctx),
        ):
            await core_db.init_db()

        self.assertTrue(any("pg_advisory_lock" in s for s in exec_sqls))
        self.assertTrue(any("pg_advisory_unlock" in s for s in exec_sqls))
        self.assertTrue(any(isinstance(o, WhitelistIpModel) for o in added_first))
        self.assertTrue(
            any(isinstance(o, SystemFlagModel) and o.key == core_db.WHITELIST_SEEDED_FLAG for o in added_first)
        )

        # Second run: flag exists -> does NOT re-add deleted default whitelist IPs
        added_second = []
        sess2 = MagicMock()
        sess2.execute = AsyncMock(return_value=_ScalarList([MagicMock()]))
        sess2.get = AsyncMock(
            side_effect=lambda model, key: SystemFlagModel(key=key, value="1")
            if model is SystemFlagModel
            else None
        )
        sess2.add = lambda obj: added_second.append(obj)
        sess2.add_all = MagicMock()
        sess2.commit = AsyncMock()
        sess2_ctx = MagicMock()
        sess2_ctx.__aenter__ = AsyncMock(return_value=sess2)
        sess2_ctx.__aexit__ = AsyncMock(return_value=False)

        with (
            patch.object(core_db, "engine", fake_engine),
            patch.object(core_db, "AsyncSessionLocal", return_value=sess2_ctx),
        ):
            await core_db.init_db()

        self.assertFalse(any(isinstance(o, WhitelistIpModel) for o in added_second))

        # Production init_db fails with clear message if Alembic tables are missing
        old_env = settings.app_env
        try:
            settings.app_env = "production"
            fake_conn_missing = MagicMock()
            fake_conn_missing.dialect = types.SimpleNamespace(name="postgresql")
            fake_conn_missing.exec_driver_sql = AsyncMock()
            fake_conn_missing.run_sync = AsyncMock(return_value=["attack_events", "audit_logs"])
            missing_ctx = MagicMock()
            missing_ctx.__aenter__ = AsyncMock(return_value=fake_conn_missing)
            missing_ctx.__aexit__ = AsyncMock(return_value=False)
            missing_engine = MagicMock()
            missing_engine.begin = MagicMock(return_value=missing_ctx)

            with self.assertRaises(RuntimeError) as exc_mig:
                await core_db.init_db(target_engine=missing_engine, session_factory=lambda: sess2_ctx)
            self.assertIn("Chưa chạy alembic upgrade head", str(exc_mig.exception))
        finally:
            settings.app_env = old_env


    def test_phase5_nginx_docker_compose_and_hardening(self):
        import shutil
        import subprocess

        default_conf = (BACKEND_ROOT / "nginx" / "default.conf").read_text(encoding="utf-8")
        entrypoint_sh = (BACKEND_ROOT / "nginx" / "entrypoint.sh").read_text(encoding="utf-8")
        backend_df = (BACKEND_ROOT / "Dockerfile").read_text(encoding="utf-8")
        compose_yml = (BACKEND_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        root_df = (BACKEND_ROOT.parent / "Dockerfile").read_text(encoding="utf-8")

        self.assertIn("map $http_upgrade $connection_upgrade", default_conf)
        self.assertIn("map $uri $api_csp_header", default_conf)
        self.assertIn("limit_req_zone", default_conf)
        self.assertIn("limit_conn_zone", default_conf)
        self.assertIn("limit_req_status 429;", default_conf)
        self.assertIn("limit_conn_status 429;", default_conf)
        self.assertIn("X-Content-Type-Options", default_conf)
        self.assertIn("/etc/nginx/blocklist/blocked_ips.conf", default_conf)
        self.assertIn("location /api/v1/", default_conf)
        self.assertIn("location /ws/", default_conf)
        self.assertIn("location = /api/stream", default_conf)
        self.assertIn("proxy_buffering off;", default_conf)
        self.assertIn("172.28.0.14:3000", default_conf)

        self.assertIn("set_real_ip_from", entrypoint_sh)
        self.assertIn("real_ip_header X-Forwarded-For;", entrypoint_sh)
        self.assertIn("$is_trusted_tls_proxy", entrypoint_sh)
        self.assertIn("$trusted_https_ok", entrypoint_sh)
        self.assertIn("$proxy_forwarded_proto", entrypoint_sh)
        self.assertIn("limit_req_status 429;", entrypoint_sh)
        self.assertIn("limit_conn_status 429;", entrypoint_sh)
        self.assertIn("ssl_prefer_server_ciphers off;", entrypoint_sh)
        self.assertIn("ssl_session_tickets off;", entrypoint_sh)
        self.assertIn("chown 0:0", entrypoint_sh)
        self.assertIn("nginx -t validation failed", entrypoint_sh)
        self.assertIn("NGINX_TRUSTED_PROXY_CIDRS must be explicitly configured", entrypoint_sh)
        self.assertIn("location = /api/stream", entrypoint_sh)
        self.assertIn("http://172.28.0.14:3000", entrypoint_sh)

        backend_ep = (BACKEND_ROOT / "docker-entrypoint.sh").read_text(encoding="utf-8")
        alembic_ini = (BACKEND_ROOT / "alembic.ini").read_text(encoding="utf-8")
        gitignore = (BACKEND_ROOT.parent / ".gitignore").read_text(encoding="utf-8")
        root_dockerignore = (BACKEND_ROOT.parent / ".dockerignore").read_text(encoding="utf-8")
        backend_dockerignore = (BACKEND_ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.12-slim AS builder", backend_df)
        self.assertIn("USER appsec", backend_df)
        self.assertIn("HEALTHCHECK", backend_df)
        self.assertIn('ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]', backend_df)
        self.assertIn("alembic upgrade head", backend_ep)
        self.assertIn("UVICORN_WORKERS", backend_ep)
        self.assertIn("path_separator = os", alembic_ini)
        self.assertIn("server.js", gitignore)
        self.assertIn("node_modules", root_dockerignore)
        self.assertIn(".env*", root_dockerignore)
        self.assertIn("__pycache__", backend_dockerignore)
        self.assertIn(".env*", backend_dockerignore)
        self.assertTrue((BACKEND_ROOT / "alembic" / "script.py.mako").read_text(encoding="utf-8").strip())

        compose_override = (BACKEND_ROOT / "docker-compose.override.yml").read_text(encoding="utf-8")
        self.assertIn("nginx_blocklist:/etc/nginx/blocklist", compose_yml)
        self.assertNotIn("nginx_conf:/etc/nginx/conf.d", compose_yml)
        self.assertNotIn("./app:/app/app:ro", compose_yml)
        self.assertNotIn("127.0.0.1:8000:8000", compose_yml)
        self.assertNotIn("127.0.0.1:3000:3000", compose_yml)
        self.assertIn("./app:/app/app:ro", compose_override)
        self.assertIn("127.0.0.1:8000:8000", compose_override)
        self.assertIn("127.0.0.1:3000:3000", compose_override)
        self.assertIn("cap_drop:", compose_yml)
        self.assertIn("no-new-privileges:true", compose_yml)
        self.assertIn("read_only: true", compose_yml)
        self.assertIn("172.28.0.0/24", compose_yml)
        self.assertIn("ipv4_address: 172.28.0.12", compose_yml)
        self.assertIn('TRUSTED_PROXIES: ${TRUSTED_PROXIES:-["172.28.0.13/32","172.28.0.14/32"]}', compose_yml)
        self.assertIn("TRUSTED_PROXIES: ${BFF_TRUSTED_PROXIES:-172.28.0.13/32}", compose_yml)
        self.assertIn("TOTP_ENCRYPTION_KEY:", compose_yml)
        self.assertIn("sentinel-bff:", compose_yml)
        self.assertNotIn('profiles: ["bff"]', compose_yml)
        self.assertIn("integration-test:", compose_yml)
        self.assertIn('profiles: ["ci"]', compose_yml)
        self.assertIn("BFF_NODE_ENV", compose_yml)
        self.assertIn("USER node", root_df)
        self.assertIn("HEALTHCHECK", root_df)
        self.assertIn("COPY models ./models", backend_df)
        self.assertIn("ML_ENABLED: ${ML_ENABLED:-false}", compose_yml)
        self.assertIn("ML_MODEL_PATH: ${ML_MODEL_PATH:-/app/models/payload_clf.joblib}", compose_yml)
        self.assertIn("ML_MODEL_SHA256: ${ML_MODEL_SHA256:-}", compose_yml)
        self.assertIn("ML_BLOCK_THRESHOLD: ${ML_BLOCK_THRESHOLD:-0.98}", compose_yml)
        self.assertIn("ML_REVIEW_THRESHOLD: ${ML_REVIEW_THRESHOLD:-0.68}", compose_yml)
        self.assertIn("ML_MODE: ${ML_MODE:-detect_only}", compose_yml)
        self.assertIn("ML_MAX_PAYLOAD_CHARS: ${ML_MAX_PAYLOAD_CHARS:-4096}", compose_yml)

        nginx_bin = shutil.which("nginx") or ("/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else None)
        if nginx_bin:
            with tempfile.TemporaryDirectory() as tmpdir:
                bl = os.path.join(tmpdir, "blocked_ips.conf")
                with open(bl, "w", encoding="utf-8"):
                    pass
                vhost = (
                    default_conf.replace("/etc/nginx/blocklist/blocked_ips.conf", bl)
                    .replace("sentinel-api:8000", "127.0.0.1:8000")
                    .replace("listen 80;", "listen 18080;")
                )
                vhost_path = os.path.join(tmpdir, "default.conf")
                with open(vhost_path, "w", encoding="utf-8") as fh:
                    fh.write(vhost)
                main_conf = os.path.join(tmpdir, "nginx.conf")
                with open(main_conf, "w", encoding="utf-8") as fh:
                    fh.write(
                        f"pid {tmpdir}/nginx.pid;\n"
                        f"error_log {tmpdir}/error.log;\n"
                        "events { worker_connections 128; }\n"
                        "http {\n"
                        f"    client_body_temp_path {tmpdir}/body;\n"
                        f"    proxy_temp_path {tmpdir}/proxy;\n"
                        f"    fastcgi_temp_path {tmpdir}/fastcgi;\n"
                        f"    uwsgi_temp_path {tmpdir}/uwsgi;\n"
                        f"    scgi_temp_path {tmpdir}/scgi;\n"
                        "    access_log off;\n"
                        f"    include {vhost_path};\n"
                        "}\n"
                    )
                res = subprocess.run([nginx_bin, "-t", "-c", main_conf], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, msg=res.stderr)


    def test_alembic_upgrade_downgrade_and_metadata_check(self):
        try:
            from alembic import command as alembic_command
            from alembic.config import Config as AlembicConfig
            from alembic.util.exc import CommandError as AlembicCommandError
            import sqlalchemy as sa_real
        except ImportError:
            self.skipTest("Chưa cài đặt alembic hoặc sqlalchemy thật để chạy kiểm tra migration.")
            return

        if not hasattr(sa_real, "create_engine"):
            self.skipTest("Môi trường dùng SQLAlchemy stub, bỏ qua test migration thực tế.")
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "alembic_test.sqlite3")
            sync_url = f"sqlite:///{db_file}"
            cfg = AlembicConfig(str(BACKEND_ROOT / "alembic.ini"))
            cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
            cfg.set_main_option("sqlalchemy.url", sync_url)
            sync_engine = sa_real.create_engine(sync_url)
            try:
                with sync_engine.begin() as connection:
                    cfg.attributes["connection"] = connection
                    alembic_command.upgrade(cfg, "head")
                    alembic_command.check(cfg)
                    alembic_command.downgrade(cfg, "base")
            except AlembicCommandError as exc:
                self.fail(f"Alembic upgrade/check/downgrade failed: {exc}")
            finally:
                sync_engine.dispose()

    def test_item6_default_app_env_production_and_required_bff_metrics_tokens(self):
        """Item 6: Settings defaults to production when APP_ENV is unset; production requires BFF_SERVICE_TOKEN & METRICS_TOKEN; docker-compose enforces :?."""
        from cryptography.fernet import Fernet as _Fernet

        # 1. With APP_ENV unset, Settings() MUST default to production and refuse missing secrets
        saved_env = os.environ.pop("APP_ENV", None)
        try:
            with self.assertRaises(ValueError):
                Settings()
            prod_default = Settings(
                soc_admin_password="SuperStrongPassword!2026",
                soc_token_secret="a" * 40,
                fim_agent_token="b" * 24,
                metrics_token="m" * 24,
                bff_service_token="s" * 24,
                totp_encryption_key=_Fernet.generate_key().decode("ascii"),
                database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
                redis_url="redis://:realprodredis@redis:6379/0",
                trusted_proxies=["172.28.0.13/32"],
            )
            self.assertEqual(prod_default.app_env, "production")
            self.assertTrue(prod_default.require_2fa)
            self.assertTrue(prod_default.admin_2fa_bootstrap_required)
            self.assertTrue(prod_default.fail_closed_on_redis_error)
            prod_default.validate_startup_security()
        finally:
            if saved_env is not None:
                os.environ["APP_ENV"] = saved_env

        # 2. Missing or short BFF_SERVICE_TOKEN in production -> RuntimeError
        missing_bff = Settings(
            app_env="production",
            soc_admin_password="SuperStrongPassword!2026",
            soc_token_secret="a" * 40,
            fim_agent_token="b" * 24,
            metrics_token="m" * 24,
            bff_service_token="",
            totp_encryption_key=_Fernet.generate_key().decode("ascii"),
            database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
            redis_url="redis://:realprodredis@redis:6379/0",
            trusted_proxies=["172.28.0.13/32"],
        )
        with self.assertRaises(RuntimeError) as bff_ctx:
            missing_bff.validate_startup_security()
        self.assertIn("BFF_SERVICE_TOKEN", str(bff_ctx.exception))

        # 3. Missing METRICS_TOKEN in production -> RuntimeError
        missing_metrics = Settings(
            app_env="production",
            soc_admin_password="SuperStrongPassword!2026",
            soc_token_secret="a" * 40,
            fim_agent_token="b" * 24,
            metrics_token="",
            bff_service_token="s" * 24,
            totp_encryption_key=_Fernet.generate_key().decode("ascii"),
            database_url="postgresql+asyncpg://sentinel:realprodpass@postgres:5432/sentinel",
            redis_url="redis://:realprodredis@redis:6379/0",
            trusted_proxies=["172.28.0.13/32"],
        )
        with self.assertRaises(RuntimeError) as m_ctx:
            missing_metrics.validate_startup_security()
        self.assertIn("METRICS_TOKEN", str(m_ctx.exception))

        # 4. docker-compose.yml must enforce ${BFF_SERVICE_TOKEN:?...} for both sentinel-api and sentinel-bff
        compose_text = (BACKEND_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("${BFF_SERVICE_TOKEN:-}", compose_text)
        self.assertIn("BFF_SERVICE_TOKEN: ${BFF_SERVICE_TOKEN:?", compose_text)
        self.assertIn("FASTAPI_SERVICE_TOKEN: ${BFF_SERVICE_TOKEN:?", compose_text)
        self.assertIn("METRICS_TOKEN: ${METRICS_TOKEN:?", compose_text)
        self.assertIn("BFF_TOKEN_SECRET: ${BFF_TOKEN_SECRET:?", compose_text)

        override_text = (BACKEND_ROOT / "docker-compose.override.yml").read_text(encoding="utf-8")
        self.assertIn("APP_ENV: development", override_text)

    def test_nginx_entrypoint_prod_blocks_internal_endpoints_rate_limits_sse_and_validates_cidrs(self):
        import re
        import stat
        import subprocess

        entrypoint_path = str(BACKEND_ROOT / "nginx" / "entrypoint.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_dir = os.path.join(tmpdir, "bin")
            os.makedirs(bin_dir, exist_ok=True)
            fake_nginx = os.path.join(bin_dir, "nginx")
            with open(fake_nginx, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake_nginx, os.stat(fake_nginx).st_mode | stat.S_IXUSR)

            blocklist_dir = os.path.join(tmpdir, "blocklist")
            blocklist_file = os.path.join(blocklist_dir, "blocked_ips.conf")
            conf_target = os.path.join(tmpdir, "default.conf")
            cert_file = os.path.join(tmpdir, "tls.crt")
            key_file = os.path.join(tmpdir, "tls.key")
            with open(cert_file, "w", encoding="utf-8") as fh:
                fh.write("DUMMY CERT\n")
            with open(key_file, "w", encoding="utf-8") as fh:
                fh.write("DUMMY KEY\n")

            base_env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "APP_ENV": "production",
                "NGINX_BLOCKLIST": blocklist_file,
                "NGINX_BLOCKLIST_DIR": blocklist_dir,
                "NGINX_CONF_TARGET": conf_target,
            }

            def _assert_prod_hardening(conf_text: str) -> None:
                self.assertRegex(conf_text, r"location\s*=\s*/api/v1/health/details\s*\{\s*return\s+404;\s*\}")
                self.assertRegex(conf_text, r"location\s*=\s*/metrics\s*\{\s*return\s+404;\s*\}")
                sse_match = re.search(r"location\s*=\s*/api/stream\s*\{(.*?)\n    \}", conf_text, re.DOTALL)
                self.assertIsNotNone(sse_match, "Expected location = /api/stream block in generated config")
                sse_block = sse_match.group(1)
                self.assertIn("limit_req zone=api_rate burst=10 nodelay;", sse_block)
                self.assertIn("limit_conn conn_per_ip 10;", sse_block)

            # 1. Direct TLS production server block
            tls_env = {**base_env, "NGINX_TLS_CERT": cert_file, "NGINX_TLS_KEY": key_file}
            res_tls = subprocess.run(
                ["sh", entrypoint_path],
                env=tls_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tls.returncode, 0, msg=res_tls.stderr)
            _assert_prod_hardening(open(conf_target, encoding="utf-8").read())

            # 2. EXTERNAL_TLS_TERMINATION=true production server block with valid IPv4 + IPv6 CIDRs
            ext_env = {
                **base_env,
                "NGINX_TLS_CERT": os.path.join(tmpdir, "missing.crt"),
                "NGINX_TLS_KEY": os.path.join(tmpdir, "missing.key"),
                "EXTERNAL_TLS_TERMINATION": "true",
                "NGINX_TRUSTED_PROXY_CIDRS": "172.28.0.13/32, fd00::/8",
            }
            res_ext = subprocess.run(
                ["sh", entrypoint_path],
                env=ext_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ext.returncode, 0, msg=res_ext.stderr)
            ext_conf = open(conf_target, encoding="utf-8").read()
            _assert_prod_hardening(ext_conf)
            self.assertIn("set_real_ip_from 172.28.0.13/32;", ext_conf)
            self.assertIn("set_real_ip_from fd00::/8;", ext_conf)

            # 3. Malicious / malformed NGINX_TRUSTED_PROXY_CIDRS must be rejected before writing config
            bad_cidrs = [
                "10.0.0.1; return 200;",
                "10.0.0.1 10.0.0.2",
                "10.0.0.1/33",
                "999.0.0.1/32",
                "not-a-cidr",
                "10.0.0.1\nreturn 200;",
            ]
            for bad_value in bad_cidrs:
                bad_env = {**ext_env, "NGINX_TRUSTED_PROXY_CIDRS": bad_value}
                res_bad = subprocess.run(
                    ["sh", entrypoint_path],
                    env=bad_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res_bad.returncode, 0, msg=f"Expected failure for CIDR: {bad_value!r}")
                self.assertIn("Invalid CIDR", res_bad.stderr)


if __name__ == "__main__":
    unittest.main()

