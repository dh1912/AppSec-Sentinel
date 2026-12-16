import hashlib
import os
from datetime import datetime, timezone
from typing import Iterable

import httpx
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

IGNORED_SUFFIXES = (".swp", ".tmp", ".pyc", "~")


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_initial_baselines(paths: Iterable[str]) -> dict[str, str]:
    baselines: dict[str, str] = {}
    for target in paths:
        if os.path.isfile(target) and not target.endswith(IGNORED_SUFFIXES):
            baselines[target] = compute_sha256(target)
        elif os.path.isdir(target):
            for root, _, files in os.walk(target):
                if "__pycache__" in root:
                    continue
                for name in files:
                    if name.endswith(IGNORED_SUFFIXES):
                        continue
                    full_path = os.path.join(root, name)
                    baselines[full_path] = compute_sha256(full_path)
    return baselines


class IntegrityEventHandler(FileSystemEventHandler):
    """Phase 1 FIM Daemon: theo dõi tạo/sửa/xóa tệp cấu hình và đối chiếu SHA-256."""

    def __init__(self, baselines: dict[str, str], ingest_url: str):
        self.baselines = baselines
        self.ingest_url = ingest_url

    def _report(self, path: str, status: str, current_hash: str) -> None:
        expected = self.baselines.get(path, "")
        try:
            httpx.post(
                self.ingest_url,
                json={
                    "path": path,
                    "baseline_sha256": expected,
                    "current_sha256": current_hash,
                    "status": status,
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                },
                timeout=3.0,
            )
        except httpx.HTTPError:
            pass

    def on_modified(self, event) -> None:
        if event.is_directory or event.src_path.endswith(IGNORED_SUFFIXES):
            return
        path = event.src_path
        if path not in self.baselines:
            return
        try:
            current_hash = compute_sha256(path)
        except (FileNotFoundError, PermissionError, OSError):
            return
        if current_hash != self.baselines[path]:
            self._report(path, "Modified", current_hash)

    def on_created(self, event) -> None:
        if event.is_directory or event.src_path.endswith(IGNORED_SUFFIXES):
            return
        path = event.src_path
        if path in self.baselines:
            return
        try:
            current_hash = compute_sha256(path)
        except (FileNotFoundError, PermissionError, OSError):
            return
        self._report(path, "Created", current_hash)

    def on_deleted(self, event) -> None:
        if event.is_directory:
            return
        if event.src_path in self.baselines:
            self._report(event.src_path, "Missing", "")


def start_fim_observer(watch_paths: list[str], ingest_url: str) -> Observer:
    baselines = build_initial_baselines(watch_paths)
    handler = IntegrityEventHandler(baselines=baselines, ingest_url=ingest_url)
    observer = Observer()
    for folder in watch_paths:
        if os.path.exists(folder):
            observer.schedule(handler, folder, recursive=True)
    observer.start()
    return observer
