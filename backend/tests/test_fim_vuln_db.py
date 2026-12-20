"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    BaseSecurityTestCase,
    FimBaselineModel,
    FirewallEnforcer,
    HTTPException,
    IntegrityEventHandler,
    MagicMock,
    VulnFindingModel,
    VulnReportItem,
    VulnScanError,
    _ScalarList,
    _discover_watched_files,
    _parse_pip_audit_output,
    app_main,
    asyncio,
    audit_python_dependencies_async,
    compute_sha256,
    datetime,
    is_path_within_watch_roots,
    os,
    patch,
    scan_fim_baselines_now,
    settings,
    sync_fim_baselines_with_db,
    tempfile,
    timedelta,
    timezone,
)
import app.runtime as app_runtime  # noqa: E402


class FimVulnDbRegressionTests(BaseSecurityTestCase):
    async def test_vuln_scanner_composite_keys_and_resolved_transition(self):
        sample_json = (
            '{"dependencies":['
            '{"name":"pkg-a","version":"1.0.0","vulns":[{"id":"CVE-2025-0001","description":"Shared CVE A"}]},'
            '{"name":"pkg-b","version":"2.0.0","vulns":[{"id":"CVE-2025-0001","description":"Shared CVE B","severity":[{"score":9.4}]}]}'
            "]}"
        )
        findings = _parse_pip_audit_output(sample_json, datetime.now(timezone.utc).isoformat())
        self.assertEqual(len(findings), 2)
        self.assertIsNone(findings[0].cvss)
        self.assertEqual(findings[0].severity, "Unknown")
        self.assertEqual(findings[1].cvss, 9.4)
        self.assertEqual(findings[1].severity, "Critical")

        # Kiểm tra upsert đa gói trùng CVE và chuyển trạng thái Resolved cho lỗ hổng đã vá
        stale_row = VulnFindingModel(
            id=1,
            finding_key="CVE-2024-9999::oldpkg==0.1",
            cve_id="CVE-2024-9999",
            title="Old fixed vuln",
            component="oldpkg==0.1",
            cvss=7.5,
            severity="High",
            remediation="Upgrade",
            status="Open",
        )
        added = []
        db = MagicMock()
        db.execute = AsyncMock(return_value=_ScalarList([stale_row]))
        db.add = lambda obj: added.append(obj)
        db.commit = AsyncMock()

        scan_items = [
            VulnReportItem(
                cve_id="CVE-2025-0001",
                title="Shared CVE A",
                component="pkg-a==1.0.0",
                cvss=None,
                severity="Unknown",
                remediation="Upgrade A",
                detected_at=datetime.now(timezone.utc).isoformat(),
            ),
            VulnReportItem(
                cve_id="CVE-2025-0001",
                title="Shared CVE B",
                component="pkg-b==2.0.0",
                cvss=9.4,
                severity="Critical",
                remediation="Upgrade B",
                detected_at=datetime.now(timezone.utc).isoformat(),
            ),
        ]
        with patch("app.routers.vuln.audit_python_dependencies_async", AsyncMock(return_value=scan_items)):
            res = await app_main.run_vuln_scan(db=db, _admin={"sub": "soc-admin"})

        self.assertEqual(res["added_count"], 2)
        self.assertEqual(res["resolved_count"], 1)
        self.assertEqual(stale_row.status, "Resolved")
        vuln_rows = [row for row in added if isinstance(row, VulnFindingModel)]
        self.assertEqual({row.finding_key for row in vuln_rows}, {"CVE-2025-0001::pkg-a==1.0.0", "CVE-2025-0001::pkg-b==2.0.0"})

        fake_proc = MagicMock()
        fake_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError())
        fake_proc.kill = MagicMock()
        fake_proc.wait = AsyncMock()
        with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)):
            with self.assertRaises(VulnScanError):
                await audit_python_dependencies_async("requirements.txt")
        fake_proc.kill.assert_called_once()


    async def test_fim_pending_approval_symlink_bounds_and_deduplication(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            watch_dir = os.path.join(tmpdir, "watched")
            outside_dir = os.path.join(tmpdir, "outside")
            os.makedirs(watch_dir, exist_ok=True)
            os.makedirs(outside_dir, exist_ok=True)

            inside_file = os.path.join(watch_dir, "nginx.conf")
            outside_file = os.path.join(outside_dir, "secret.txt")
            escape_link = os.path.join(watch_dir, "escape_link.txt")
            with open(inside_file, "w", encoding="utf-8") as fh:
                fh.write("initial content")
            with open(outside_file, "w", encoding="utf-8") as fh:
                fh.write("outside content")
            os.symlink(outside_file, escape_link)

            ok_in, resolved_in = is_path_within_watch_roots(inside_file, [watch_dir])
            ok_out, _ = is_path_within_watch_roots(outside_file, [watch_dir])
            ok_link, _ = is_path_within_watch_roots(escape_link, [watch_dir])
            ok_tmp, _ = is_path_within_watch_roots(os.path.join(watch_dir, "blocked_ips.conf.tmp"), [watch_dir])

            self.assertTrue(ok_in)
            self.assertFalse(ok_out)
            self.assertFalse(ok_link)
            self.assertFalse(ok_tmp)

            # Tệp mới khi khởi động KHÔNG được auto-verify mà phải là PendingApproval
            added_boot = []
            db_boot = MagicMock()
            db_boot.execute = AsyncMock(return_value=_ScalarList([]))
            db_boot.add = lambda obj: added_boot.append(obj)
            db_boot.commit = AsyncMock()
            boot_baselines = await sync_fim_baselines_with_db(db_boot, [watch_dir])
            self.assertEqual(boot_baselines, {})
            fim_records = [o for o in added_boot if isinstance(o, FimBaselineModel)]
            self.assertEqual(len(fim_records), 1)
            self.assertEqual(fim_records[0].status, "PendingApproval")
            self.assertEqual(fim_records[0].baseline_sha256, "")

            # Quét thực tế khi đã được Verified -> Modified
            initial_hash = compute_sha256(resolved_in)
            row = FimBaselineModel(
                file_path=resolved_in,
                service_name="Nginx",
                baseline_sha256=initial_hash,
                current_sha256=initial_hash,
                status="Verified",
                last_checked=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
            with open(resolved_in, "w", encoding="utf-8") as fh:
                fh.write("tampered content!")

            db = MagicMock()
            db.execute = AsyncMock(return_value=_ScalarList([row]))
            db.add = MagicMock()
            db.commit = AsyncMock()
            redis_mock = MagicMock()
            redis_mock.publish = AsyncMock()
            baselines = {resolved_in: initial_hash}

            summary = await scan_fim_baselines_now(db, baselines, redis_mock)
            self.assertEqual(summary["checked_count"], 1)
            self.assertEqual(summary["modified_count"], 1)
            self.assertEqual(row.status, "Modified")
            self.assertEqual(row.baseline_sha256, initial_hash)

            # Kiểm tra deduplicate sự kiện watcher
            posted = []
            handler = IntegrityEventHandler(
                baselines=baselines,
                ingest_url="http://127.0.0.1:8000/api/v1/fim-alert",
                fim_token="test-token",
                watch_paths=[watch_dir],
            )
            with patch("app.agent.fim_watcher.httpx.post", side_effect=lambda *a, **kw: posted.append(kw["json"])):
                handler._check_path_integrity(inside_file, "Modified")
                handler._check_path_integrity(inside_file, "Modified")
                self.assertEqual(len(posted), 1)


    async def test_db_retention_prunes_expired_and_capped_events(self):
        # enforce_db_retention hiện dọn cả attack_events (30 ngày / 5000) và audit_logs (180 ngày / 50000)
        res1 = MagicMock(rowcount=3)
        cnt = _ScalarList([settings.max_attack_events + 5])
        res2 = MagicMock(rowcount=5)
        audit_res1 = MagicMock(rowcount=2)
        audit_cnt = _ScalarList([settings.max_audit_logs + 4])
        audit_res2 = MagicMock(rowcount=4)
        db = MagicMock()
        db.execute = AsyncMock(side_effect=[res1, cnt, res2, audit_res1, audit_cnt, audit_res2])
        db.commit = AsyncMock()
        deleted = await app_main.enforce_db_retention(db)
        self.assertEqual(deleted, 14)
        db.commit.assert_awaited_once()


    async def test_phase4_fim_ignore_leader_rate_limit_vuln_lock_and_effective_layer(self):
        # 1. Mặc định fim_watch_paths chỉ giám sát /app/app/core và fim_ignore_patterns bỏ qua blocked_ips.conf
        self.assertEqual(settings.fim_watch_paths, ["/app/app/core"])
        self.assertIn("blocked_ips.conf", settings.fim_ignore_patterns)

        with tempfile.TemporaryDirectory() as tmpdir:
            app_file = os.path.join(tmpdir, "security.py")
            ignored_file = os.path.join(tmpdir, "blocked_ips.conf")
            with open(app_file, "w", encoding="utf-8") as fh:
                fh.write("print('ok')")
            with open(ignored_file, "w", encoding="utf-8") as fh:
                fh.write("deny 1.2.3.4;")

            ok_app, _ = is_path_within_watch_roots(app_file, [tmpdir])
            ok_ignored, _ = is_path_within_watch_roots(ignored_file, [tmpdir])
            self.assertTrue(ok_app)
            self.assertFalse(ok_ignored)
            discovered = _discover_watched_files([tmpdir])
            self.assertEqual(discovered, [os.path.realpath(app_file)])

        # 2. Multi-worker FIM leader lock qua Redis SET NX EX & rate limit /api/v1/fim-alert
        old_redis = app_runtime.redis_client
        try:
            fake_r = MagicMock()
            fake_r.set = AsyncMock(side_effect=[True, False])
            fake_r.eval = AsyncMock(return_value=0)
            app_runtime.redis_client = fake_r

            self.assertTrue(await app_main.acquire_fim_leader_lock("worker-1"))
            self.assertFalse(await app_main.acquire_fim_leader_lock("worker-2"))

            with self.assertRaises(HTTPException) as ctx429:
                await app_main.ingest_fim_alert(
                    body=app_main.FimAlertRequest(path="/app/app/core/security.py"),
                    db=MagicMock(),
                    _auth="fim:testscope",
                )
            self.assertEqual(ctx429.exception.status_code, 429)
        finally:
            app_runtime.redis_client = old_redis

        # 3. Vuln scanner: ưu tiên alias CVE-, giữ advisory gốc trong title, truyền --progress-spinner off,
        # giữ nguyên detected_at khi cập nhật last_seen_at và chặn quét đồng thời bằng 409
        pip_json = (
            '{"dependencies":[{"name":"urllib3","version":"1.26.0","vulns":[{'
            '"id":"PYSEC-2023-212","aliases":["GHSA-g4mx-q9vg-27p4","CVE-2023-45803"],'
            '"description":"Cookie leakage on redirect","severity":[{"score":6.1}]}]}]}'
        )
        parsed = _parse_pip_audit_output(pip_json, datetime.now(timezone.utc).isoformat())
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].cve_id, "CVE-2023-45803")
        self.assertIn("PYSEC-2023-212", parsed[0].title)

        captured_args = []
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b'{"dependencies":[]}', b""))

        async def _fake_exec(*args, **_kwargs):
            captured_args.extend(args)
            return fake_proc

        with patch("asyncio.create_subprocess_exec", _fake_exec):
            await audit_python_dependencies_async("requirements.txt")
        self.assertIn("--local", captured_args)
        self.assertNotIn("-r", captured_args)
        self.assertIn("--cache-dir", captured_args)
        self.assertIn("--progress-spinner", captured_args)
        self.assertIn("off", captured_args)

        original_detected = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        existing_vuln = VulnFindingModel(
            id=10,
            finding_key="CVE-2023-45803::urllib3==1.26.0",
            cve_id="CVE-2023-45803",
            title="Old title",
            component="urllib3==1.26.0",
            cvss=6.1,
            severity="Medium",
            remediation="Upgrade",
            status="Open",
            detected_at=original_detected,
            last_seen_at=original_detected,
        )
        db_vuln = MagicMock()
        db_vuln.execute = AsyncMock(return_value=_ScalarList([existing_vuln]))
        db_vuln.add = MagicMock()
        db_vuln.commit = AsyncMock()
        with patch("app.routers.vuln.audit_python_dependencies_async", AsyncMock(return_value=parsed)):
            await app_main.run_vuln_scan(db=db_vuln, _admin={"sub": "soc-admin"})
        self.assertEqual(existing_vuln.detected_at, original_detected)
        self.assertGreater(existing_vuln.last_seen_at, original_detected)

        # Kiểm tra asyncio.Lock trả 409 khi đang có scan chạy song song
        await app_main.vuln_scan_lock.acquire()
        try:
            with self.assertRaises(HTTPException) as ctx409:
                await app_main.run_vuln_scan(db=db_vuln, _admin={"sub": "soc-admin"})
            self.assertEqual(ctx409.exception.status_code, 409)
        finally:
            app_main.vuln_scan_lock.release()

        # 4. FirewallEnforcer ghi nhận layer thực tế (WAF Nginx) khi iptables tắt
        with tempfile.TemporaryDirectory() as tmpdir:
            block_path = os.path.join(tmpdir, "blocked_ips.conf")
            old_block_path = settings.nginx_blocklist_path
            old_ipt = settings.enable_iptables
            try:
                settings.nginx_blocklist_path = block_path
                settings.enable_iptables = False
                r_mock = MagicMock()
                r_mock.sismember = AsyncMock(return_value=False)
                r_mock.exists = AsyncMock(return_value=0)
                r_mock.setex = AsyncMock()
                db_fw = MagicMock()
                db_fw.get = AsyncMock(return_value=None)
                db_fw.execute = AsyncMock(return_value=_ScalarList([]))
                added_fw = []
                db_fw.add = lambda obj: added_fw.append(obj)
                db_fw.commit = AsyncMock()

                enforcer = FirewallEnforcer(r_mock)
                ok_blk, note_blk, status_blk = await enforcer.block_ip(
                    db=db_fw,
                    ip="198.51.100.77",
                    reason="DDoS test",
                    layer="Firewall iptables",
                    ttl_seconds=600,
                )
                self.assertTrue(ok_blk)
                self.assertEqual(status_blk, "iptables_disabled_nginx_only")
                self.assertIn("iptables đang tắt", note_blk)
                self.assertEqual(added_fw[0].layer, "WAF Nginx")
            finally:
                settings.nginx_blocklist_path = old_block_path
                settings.enable_iptables = old_ipt




if __name__ == "__main__":
    unittest.main()
