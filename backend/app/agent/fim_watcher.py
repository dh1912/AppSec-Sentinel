import fnmatch
import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from app.core.config import settings
from app.core.db import AttackEventModel, FimBaselineModel

logger = logging.getLogger("appsec.fim")
IGNORED_SUFFIXES = (".swp", ".tmp", ".pyc", "~")


def is_ignored_fim_path(raw_path: str, ignore_patterns: list[str] | None = None) -> bool:
    clean = (raw_path or "").strip()
    if not clean:
        return True
    if clean.endswith(IGNORED_SUFFIXES):
        return True
    patterns = ignore_patterns if ignore_patterns is not None else settings.fim_ignore_patterns
    basename = os.path.basename(clean)
    parts = [p for p in clean.replace("\\", "/").split("/") if p]
    for pattern in patterns:
        pat = (pattern or "").strip()
        if not pat:
            continue
        if pat in parts or fnmatch.fnmatch(basename, pat) or fnmatch.fnmatch(clean, pat):
            return True
    return False


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_path_within_watch_roots(raw_path: str, watch_paths: list[str]) -> tuple[bool, str]:
    """Kiểm tra đường dẫn tệp (kể cả sau khi giải quyết symlink) nằm bên trong các thư mục/tệp FIM được cấu hình."""
    clean = raw_path.strip()
    if not clean:
        return False, ""
    if is_ignored_fim_path(clean):
        return False, os.path.realpath(clean)
    real_target = os.path.realpath(clean)
    if is_ignored_fim_path(real_target):
        return False, real_target

    for root in watch_paths:
        real_root = os.path.realpath(root)
        if os.path.isfile(real_root) and real_target == real_root:
            return True, real_target
        try:
            if os.path.commonpath([real_target, real_root]) == real_root:
                return True, real_target
        except ValueError:
            continue
    return False, real_target


def _discover_watched_files(paths: list[str], max_files: int | None = None) -> list[str]:
    cap = max_files if max_files is not None else settings.max_fim_baselines
    discovered: list[str] = []
    seen_real: set[str] = set()

    for target in paths:
        if len(discovered) >= cap:
            break
        ok, real_target = is_path_within_watch_roots(target, paths)
        if os.path.isfile(target):
            if ok and real_target not in seen_real and not os.path.islink(target):
                seen_real.add(real_target)
                discovered.append(real_target)
        elif os.path.isdir(target):
            for root, dirs, files in os.walk(target, followlinks=False):
                dirs[:] = [
                    d
                    for d in dirs
                    if not is_ignored_fim_path(os.path.join(root, d))
                    and not os.path.islink(os.path.join(root, d))
                ]
                for name in files:
                    full_path = os.path.join(root, name)
                    if os.path.islink(full_path) or is_ignored_fim_path(full_path):
                        continue
                    ok_file, real_file = is_path_within_watch_roots(full_path, paths)
                    if ok_file and os.path.isfile(real_file) and real_file not in seen_real:
                        seen_real.add(real_file)
                        discovered.append(real_file)
                        if len(discovered) >= cap:
                            break
                if len(discovered) >= cap:
                    break
    return sorted(discovered)


async def scan_fim_baselines_now(
    db: AsyncSession,
    baselines: dict[str, str],
    redis_client=None,
    watch_paths: list[str] | None = None,
) -> dict[str, int]:
    """Đọc lại toàn bộ tệp FIM đang theo dõi trên đĩa, tính SHA-256 thật và đồng bộ trạng thái (không tự duyệt tệp chưa có baseline)."""
    rows = (await db.execute(select(FimBaselineModel))).scalars().all()
    roots = watch_paths if watch_paths is not None else settings.fim_watch_paths
    now = datetime.now(timezone.utc)
    modified_count = 0
    missing_count = 0
    pending_count = 0
    new_alerts: list[dict] = []

    for row in rows:
        is_link = os.path.islink(row.file_path)
        within_roots, abs_path = is_path_within_watch_roots(row.file_path, roots)
        path_unsafe = is_link or not within_roots

        # Bản ghi chưa được quản trị viên duyệt làm baseline
        if row.status == "PendingApproval" or not row.baseline_sha256:
            if path_unsafe or not os.path.exists(abs_path) or not os.path.isfile(abs_path):
                missing_count += 1
                row.status = "Missing"
                row.current_sha256 = ""
                row.last_checked = now
            else:
                try:
                    row.current_sha256 = compute_sha256(abs_path)
                    row.status = "PendingApproval"
                    row.last_checked = now
                    pending_count += 1
                except (FileNotFoundError, PermissionError, OSError):
                    missing_count += 1
                    row.status = "Missing"
                    row.current_sha256 = ""
                    row.last_checked = now
            continue

        if path_unsafe:
            logger.warning(
                "Bỏ qua đọc tệp FIM không an toàn (symlink=%s, within_roots=%s): %s",
                is_link,
                within_roots,
                row.file_path,
            )
            missing_count += 1
            was_alerted = row.status == "Missing"
            row.status = "Missing"
            row.current_sha256 = ""
            row.last_checked = now
            if not was_alerted:
                event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
                db.add(
                    AttackEventModel(
                        event_code=event_code,
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Manual Scan",
                        method="FS_SYMLINK",
                        endpoint=row.file_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Tệp giám sát FIM bị thay bằng symlink hoặc thoát phạm vi watch root",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current=UNSAFE_PATH",
                        matched_pattern="FIM_SYMLINK_OR_OUT_OF_BOUNDS",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
                new_alerts.append(
                    {"event_code": event_code, "attack_type": "FIM", "path": row.file_path, "status": "Missing"}
                )
            continue

        baselines[os.path.abspath(row.file_path)] = row.baseline_sha256
        baselines[abs_path] = row.baseline_sha256

        if not os.path.exists(abs_path) or not os.path.isfile(abs_path):
            missing_count += 1
            was_alerted = row.status == "Missing"
            row.status = "Missing"
            row.current_sha256 = ""
            row.last_checked = now
            if not was_alerted:
                event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
                db.add(
                    AttackEventModel(
                        event_code=event_code,
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Manual Scan",
                        method="FS_DELETE",
                        endpoint=row.file_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Tệp cấu hình giám sát bị xóa hoặc không tồn tại",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current=MISSING",
                        matched_pattern="FIM_MISSING_ON_SCAN",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
                new_alerts.append(
                    {"event_code": event_code, "attack_type": "FIM", "path": row.file_path, "status": "Missing"}
                )
            continue

        try:
            current_hash = compute_sha256(abs_path)
        except (FileNotFoundError, PermissionError, OSError) as exc:
            logger.warning("Không thể đọc tệp FIM %s: %s", abs_path, exc)
            missing_count += 1
            was_alerted = row.status == "Missing"
            row.status = "Missing"
            row.current_sha256 = ""
            row.last_checked = now
            if not was_alerted:
                event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
                db.add(
                    AttackEventModel(
                        event_code=event_code,
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Manual Scan",
                        method="FS_READ_ERROR",
                        endpoint=row.file_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Không thể đọc tệp giám sát FIM trên đĩa",
                        payload=f"error={type(exc).__name__}",
                        matched_pattern="FIM_UNREADABLE_ON_SCAN",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
                new_alerts.append(
                    {"event_code": event_code, "attack_type": "FIM", "path": row.file_path, "status": "Missing"}
                )
            continue

        row.current_sha256 = current_hash
        row.last_checked = now
        if current_hash != row.baseline_sha256:
            modified_count += 1
            was_modified = row.status == "Modified"
            row.status = "Modified"
            if not was_modified:
                event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
                db.add(
                    AttackEventModel(
                        event_code=event_code,
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Manual Scan",
                        method="FS_WRITE",
                        endpoint=row.file_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Phát hiện sai lệch mã băm SHA-256 khi quét FIM",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current={current_hash[:16]}...",
                        matched_pattern="FIM_MODIFIED_ON_SCAN",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
                new_alerts.append(
                    {"event_code": event_code, "attack_type": "FIM", "path": row.file_path, "status": "Modified"}
                )
        else:
            row.status = "Verified"
            row.changed_by = None

    await db.commit()
    if redis_client is not None:
        for alert in new_alerts:
            try:
                await redis_client.publish("sentinel:alerts", json.dumps(alert))
            except Exception:
                # Intentional: FIM database alert is already committed; Redis publish failure must not abort scan response.
                logger.exception("Không thể phát cảnh báo FIM lên Redis channel sentinel:alerts.")
    return {
        "checked_count": len(rows),
        "modified_count": modified_count,
        "missing_count": missing_count,
        "pending_count": pending_count,
    }


async def sync_fim_baselines_with_db(
    db: AsyncSession,
    watch_paths: list[str],
) -> dict[str, str]:
    """
    Nạp baseline đã lưu trong PostgreSQL khi khởi động.
    - Không tự động tin cậy tệp mới phát hiện: đánh dấu PendingApproval và tạo cảnh báo để quản trị viên duyệt.
    - Chỉ nạp các tệp đã có baseline đã duyệt vào dict watcher.
    """
    existing_rows = (await db.execute(select(FimBaselineModel))).scalars().all()
    db_map: dict[str, FimBaselineModel] = {
        (os.path.abspath(r.file_path) if os.path.islink(r.file_path) else os.path.realpath(r.file_path)): r
        for r in existing_rows
    }
    baselines: dict[str, str] = {}
    for row in existing_rows:
        if row.baseline_sha256 and row.status != "PendingApproval":
            if os.path.islink(row.file_path):
                continue
            within_roots, resolved_row_path = is_path_within_watch_roots(row.file_path, watch_paths)
            if not within_roots:
                continue
            baselines[os.path.abspath(row.file_path)] = row.baseline_sha256
            baselines[resolved_row_path] = row.baseline_sha256

    discovered_files = _discover_watched_files(watch_paths)
    now = datetime.now(timezone.utc)
    total_records = len(db_map)

    # 1. Ghi nhận tệp mới phát hiện ở trạng thái chờ duyệt (PendingApproval), KHÔNG auto-verify
    for file_path in discovered_files:
        if file_path not in db_map:
            if total_records >= settings.max_fim_baselines:
                logger.warning("Đạt giới hạn %s bản ghi FIM, bỏ qua tệp mới %s.", settings.max_fim_baselines, file_path)
                break
            try:
                digest = compute_sha256(file_path)
            except (FileNotFoundError, PermissionError, OSError):
                continue
            row = FimBaselineModel(
                file_path=file_path,
                service_name="Watched Config / Code",
                baseline_sha256="",
                current_sha256=digest,
                status="PendingApproval",
                changed_by="Chờ quản trị viên duyệt baseline",
                last_checked=now,
            )
            db.add(row)
            db.add(
                AttackEventModel(
                    event_code=f"EVT-{uuid.uuid4().hex[:6].upper()}",
                    source_ip="127.0.0.1",
                    origin="Host nội bộ · FIM Discovery",
                    method="FS_CREATE",
                    endpoint=file_path,
                    attack_type="FIM",
                    severity="High",
                    rule_id="RULE-FIM-01",
                    rule_name="Phát hiện tệp mới trong thư mục giám sát (chờ duyệt Baseline)",
                    payload=f"baseline=NONE != current={digest[:16]}...",
                    matched_pattern="FIM_NEW_FILE_PENDING",
                    status="Logged",
                    auto_blocked=False,
                )
            )
            db_map[file_path] = row
            total_records += 1

    # 2. Kiểm tra lại các baseline đã được duyệt trong DB (không ghi đè baseline gốc khi sai lệch!)
    for _key, row in db_map.items():
        if row.status == "PendingApproval" or not row.baseline_sha256:
            continue
        raw_path = row.file_path
        is_link = os.path.islink(raw_path)
        within_roots, resolved_path = is_path_within_watch_roots(raw_path, watch_paths)
        if is_link or not within_roots:
            logger.warning(
                "Bỏ qua đọc tệp FIM không an toàn khi khởi động (symlink=%s, within_roots=%s): %s",
                is_link,
                within_roots,
                raw_path,
            )
            if row.status != "Missing":
                row.status = "Missing"
                row.current_sha256 = ""
                row.last_checked = now
                db.add(
                    AttackEventModel(
                        event_code=f"EVT-{uuid.uuid4().hex[:6].upper()}",
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Startup Check",
                        method="FS_SYMLINK",
                        endpoint=raw_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Tệp giám sát FIM bị thay bằng symlink hoặc thoát phạm vi khi khởi động",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current=UNSAFE_PATH",
                        matched_pattern="FIM_SYMLINK_OR_OUT_OF_BOUNDS_ON_BOOT",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
            else:
                row.last_checked = now
            continue
        if not os.path.exists(resolved_path) or not os.path.isfile(resolved_path):
            if row.status != "Missing":
                row.status = "Missing"
                row.current_sha256 = ""
                row.last_checked = now
                db.add(
                    AttackEventModel(
                        event_code=f"EVT-{uuid.uuid4().hex[:6].upper()}",
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Startup Check",
                        method="FS_DELETE",
                        endpoint=raw_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Tệp cấu hình giám sát bị xóa khi khởi động lại",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current=MISSING",
                        matched_pattern="FIM_MISSING_ON_BOOT",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
            else:
                row.last_checked = now
            continue

        try:
            current_hash = compute_sha256(resolved_path)
        except (FileNotFoundError, PermissionError, OSError):
            continue

        row.current_sha256 = current_hash
        row.last_checked = now
        if current_hash != row.baseline_sha256:
            if row.status != "Modified":
                row.status = "Modified"
                db.add(
                    AttackEventModel(
                        event_code=f"EVT-{uuid.uuid4().hex[:6].upper()}",
                        source_ip="127.0.0.1",
                        origin="Host nội bộ · FIM Startup Check",
                        method="FS_WRITE",
                        endpoint=raw_path,
                        attack_type="FIM",
                        severity="Critical",
                        rule_id="RULE-FIM-01",
                        rule_name="Phát hiện sai lệch SHA-256 tồn tại từ trước khi khởi động",
                        payload=f"baseline={row.baseline_sha256[:16]}... != current={current_hash[:16]}...",
                        matched_pattern="FIM_MODIFIED_ON_BOOT",
                        status="Logged",
                        auto_blocked=False,
                    )
                )
        else:
            row.status = "Verified"

    await db.commit()
    return baselines


class IntegrityEventHandler(FileSystemEventHandler):
    """Phase 1 FIM Daemon: theo dõi tạo/sửa/xóa/rename, chặn symlink thoát khỏi watch root và khử trùng lặp cảnh báo."""

    def __init__(
        self,
        baselines: dict[str, str],
        ingest_url: str,
        fim_token: str,
        watch_paths: list[str] | None = None,
    ):
        self.baselines = baselines
        self.ingest_url = ingest_url
        self.fim_token = fim_token
        self.watch_paths = watch_paths if watch_paths is not None else settings.fim_watch_paths
        self._last_reported: dict[str, tuple[str, str]] = {}

    def _report(self, path: str, status: str, current_hash: str) -> None:
        signature = (status, current_hash)
        if self._last_reported.get(path) == signature:
            return

        expected = self.baselines.get(path, "")
        try:
            resp = httpx.post(
                self.ingest_url,
                headers={"X-FIM-Token": self.fim_token},
                json={
                    "path": path,
                    "baseline_sha256": expected,
                    "current_sha256": current_hash,
                    "status": status,
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                },
                timeout=3.0,
            )
        except httpx.HTTPError as exc:
            logger.warning("Không thể gửi cảnh báo FIM cho %s (%s): %s", path, status, exc)
            return

        status_code = getattr(resp, "status_code", None)
        if isinstance(status_code, int) and 200 <= status_code < 300:
            if len(self._last_reported) >= 4096:
                self._last_reported.clear()
            self._last_reported[path] = signature
        else:
            logger.warning(
                "Cảnh báo FIM cho %s (%s) bị từ chối với mã HTTP %s; không cache để thử lại lần sau.",
                path,
                status,
                status_code,
            )

    def _check_path_integrity(self, raw_path: str, event_kind: str) -> None:
        allowed, real_path = is_path_within_watch_roots(raw_path, self.watch_paths)
        if not allowed or not real_path:
            return
        if os.path.islink(raw_path):
            return

        abs_path = os.path.abspath(raw_path)
        expected = self.baselines.get(real_path) or self.baselines.get(abs_path)

        try:
            current_hash = compute_sha256(real_path)
        except FileNotFoundError:
            if expected is not None:
                self._report(real_path, "Missing", "")
            return
        except (PermissionError, OSError):
            if expected is not None:
                self._report(real_path, "Missing", "")
            return

        if expected is not None:
            if current_hash != expected:
                self._report(real_path, "Modified", current_hash)
            else:
                self._last_reported.pop(real_path, None)
        elif event_kind in ("Created", "Moved"):
            self._report(real_path, "PendingApproval", current_hash)

    def on_modified(self, event) -> None:
        if event.is_directory:
            return
        self._check_path_integrity(event.src_path, "Modified")

    def on_created(self, event) -> None:
        if event.is_directory:
            return
        self._check_path_integrity(event.src_path, "Created")

    def on_moved(self, event) -> None:
        if event.is_directory:
            return
        src_allowed, src_real = is_path_within_watch_roots(event.src_path, self.watch_paths)
        src_abs = os.path.abspath(event.src_path)
        if src_allowed and (src_real in self.baselines or src_abs in self.baselines) and not os.path.exists(src_real):
            self._report(src_real, "Missing", "")
        self._check_path_integrity(event.dest_path, "Moved")

    def on_deleted(self, event) -> None:
        if event.is_directory or is_ignored_fim_path(event.src_path):
            return
        src_abs = os.path.abspath(event.src_path)
        src_real = os.path.realpath(event.src_path)
        target = src_real if src_real in self.baselines else (src_abs if src_abs in self.baselines else None)
        if target:
            self._report(target, "Missing", "")


def start_fim_observer(
    watch_paths: list[str],
    ingest_url: str,
    baselines: dict[str, str],
    fim_token: str | None = None,
) -> BaseObserver:
    token = fim_token or settings.fim_agent_token
    handler = IntegrityEventHandler(
        baselines=baselines,
        ingest_url=ingest_url,
        fim_token=token,
        watch_paths=watch_paths,
    )
    observer = Observer()
    for folder in watch_paths:
        if os.path.exists(folder):
            observer.schedule(handler, folder, recursive=True)
    observer.start()
    return observer
