"""Real-time file system monitoring using Watchdog."""

import os
from pathlib import Path
from typing import Callable, List, Optional
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.config import AppConfig
from app.core.entropy import file_entropy
from app.core.logger import log_event, log_system
from app.core.models import FileEvent


class RDRSFileEventHandler(FileSystemEventHandler):
    """Normalizes raw Watchdog file events into typed FileEvents for analysis."""

    def __init__(
        self,
        config: AppConfig,
        on_event_callback: Optional[Callable[[FileEvent], None]] = None,
    ):
        super().__init__()
        self.config = config
        self.callback = on_event_callback
        self.event_count = 0

    def _should_ignore(self, path: str) -> bool:
        """Filter out internal runtime files to avoid feedback loops."""
        p_str = path.replace("\\", "/").lower()

        # Ignore directories, database files, logs, and git internals
        if p_str.endswith((".db", ".db-journal", ".db-wal", ".log", ".tmp", ".crdownload")):
            return True
        if "/.git/" in p_str or "/logs/" in p_str or "/data/quarantine/" in p_str:
            return True

        return False

    def _process_event(
        self,
        event_type: str,
        path: str,
        old_path: Optional[str] = None,
    ) -> None:
        if self._should_ignore(path):
            return
        if old_path and self._should_ignore(old_path):
            return

        entropy = 0.0
        size_bytes = 0

        # Calculate entropy and size for created, modified, or moved (destination) files
        if event_type in ("created", "modified", "moved"):
            try:
                p = Path(path)
                if p.is_file():
                    entropy = file_entropy(p)
                    size_bytes = p.stat().st_size
            except Exception:
                pass

        ev = FileEvent.create(
            event_type=event_type,
            path=path,
            old_path=old_path,
            entropy=entropy,
            size_bytes=size_bytes,
        )

        self.event_count += 1
        log_event(f"[{event_type.upper()}] {path} (Entropy: {entropy:.2f}, Size: {size_bytes}B)")

        if self.callback:
            self.callback(ev)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process_event("created", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process_event("modified", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process_event("deleted", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._process_event("moved", event.dest_path, old_path=event.src_path)


class FileMonitor:
    """Manages the Watchdog observer lifecycle across configured directory paths."""

    def __init__(
        self,
        config: AppConfig,
        on_event_callback: Optional[Callable[[FileEvent], None]] = None,
        watch_folders: Optional[List[str]] = None,
    ):
        self.config = config
        self.folders = watch_folders or config.watch.folders
        self.handler = RDRSFileEventHandler(config, on_event_callback)
        self.observer = Observer()

    def start(self) -> None:
        """Schedule watchers and start the observer background thread."""
        for folder in self.folders:
            p = Path(folder)
            p.mkdir(parents=True, exist_ok=True)
            self.observer.schedule(
                self.handler,
                str(p.resolve()),
                recursive=self.config.watch.recursive,
            )
            log_system(f"Active file monitor watching: {p.resolve()}")

        self.observer.start()

    def stop(self) -> None:
        """Stop watching and join observer thread."""
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=5)
            log_system("File monitor stopped.")
