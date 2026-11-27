"""Unit tests for watchdog file monitor and event handler."""

import tempfile
from pathlib import Path
from watchdog.events import FileCreatedEvent, FileDeletedEvent, FileModifiedEvent, FileMovedEvent

from app.core.config import AppConfig
from app.detectors.file_monitor import FileMonitor, RDRSFileEventHandler


def test_file_event_handler_filtering_and_events():
    cfg = AppConfig()
    received_events = []

    def on_event(ev):
        received_events.append(ev)

    handler = RDRSFileEventHandler(cfg, on_event_callback=on_event)

    # 1. Test ignoring database and internal files
    assert handler._should_ignore("/path/to/rdrs.db") is True
    assert handler._should_ignore("/path/to/system.log") is True
    assert handler._should_ignore("C:\\Users\\user\\.git\\HEAD") is True
    assert handler._should_ignore("C:\\Users\\user\\data\\quarantine\\evidence.txt") is True
    assert handler._should_ignore("/path/to/normal_file.txt") is False

    # 2. Test event triggers
    handler.on_created(FileCreatedEvent("/path/to/test_new.txt"))
    handler.on_modified(FileModifiedEvent("/path/to/test_mod.txt"))
    handler.on_deleted(FileDeletedEvent("/path/to/test_del.txt"))
    handler.on_moved(FileMovedEvent("/path/to/old.txt", "/path/to/new.txt"))

    assert len(received_events) == 4
    types = [e.event_type for e in received_events]
    assert types == ["created", "modified", "deleted", "moved"]
    assert received_events[3].old_path is not None


def test_file_monitor_lifecycle():
    with tempfile.TemporaryDirectory() as tmpdir:
        cfg = AppConfig(watch={"folders": [tmpdir], "recursive": True, "exclude_patterns": []})
        captured = []
        monitor = FileMonitor(cfg, on_event_callback=lambda ev: captured.append(ev))

        # Test starting and stopping observer without errors
        monitor.start()
        assert monitor.observer.is_alive() is True
        monitor.stop()
        assert monitor.observer.is_alive() is False
