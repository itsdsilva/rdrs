"""Unit tests for sliding window detection engine."""

from datetime import datetime, timedelta, timezone
from app.core.config import AppConfig
from app.core.models import FileEvent
from app.detectors.detection_engine import DetectionEngine


def test_detection_engine_add_and_signals():
    cfg = AppConfig()
    engine = DetectionEngine(window_seconds=60, config=cfg)

    now = datetime.now(timezone.utc)
    # Add 10 created events
    for i in range(10):
        ev = FileEvent.create(
            event_type="created",
            path=f"/fake/path/doc_{i}.txt",
            entropy=4.2,
            timestamp=now - timedelta(seconds=10 - i),
        )
        engine.add(ev)

    assert len(engine.get_window_events()) == 10
    signals = engine.signals(current_time=now)
    assert signals.files_per_minute == 10
    assert signals.renames == 0
    assert signals.avg_entropy == 4.2


def test_detection_engine_prunes_expired_events():
    cfg = AppConfig()
    engine = DetectionEngine(window_seconds=30, config=cfg)

    now = datetime.now(timezone.utc)
    # Event 1: 45 seconds ago (should be pruned)
    old_ev = FileEvent.create(
        event_type="modified",
        path="/fake/path/old.txt",
        entropy=3.0,
        timestamp=now - timedelta(seconds=45),
    )
    # Event 2: 10 seconds ago (should be retained)
    fresh_ev = FileEvent.create(
        event_type="modified",
        path="/fake/path/fresh.txt",
        entropy=5.0,
        timestamp=now - timedelta(seconds=10),
    )

    engine.add(old_ev)
    engine.add(fresh_ev)
    engine.prune(current_time=now)

    active = engine.get_window_events()
    assert len(active) == 1
    assert active[0].path.endswith("fresh.txt")


def test_detection_engine_extension_changes():
    cfg = AppConfig()
    engine = DetectionEngine(window_seconds=60, config=cfg)

    # Rename file from .docx to .locked
    rename_ev = FileEvent.create(
        event_type="moved",
        path="/fake/path/report.locked",
        old_path="/fake/path/report.docx",
        entropy=7.9,
    )
    engine.add(rename_ev)

    signals = engine.signals()
    assert signals.renames == 1
    assert signals.extension_changes == 1
    assert signals.avg_entropy == 7.9
    assert ".locked" in signals.details["detected_extensions"]


def test_detection_engine_ignores_deleted_for_ext_changes():
    cfg = AppConfig()
    engine = DetectionEngine(window_seconds=60, config=cfg)
    engine.add(FileEvent.create(event_type="deleted", path="/fake/path/old.locked"))
    signals = engine.signals()
    assert signals.extension_changes == 0


def test_detection_engine_affected_files():
    cfg = AppConfig()
    engine = DetectionEngine(window_seconds=60, config=cfg)

    engine.add(FileEvent.create("modified", "/fake/file1.txt"))
    engine.add(FileEvent.create("moved", "/fake/file2.locked", old_path="/fake/file2.txt"))

    files = engine.get_affected_files()
    assert len(files) == 3
    assert any("file1.txt" in f for f in files)
    assert any("file2.locked" in f for f in files)
    assert any("file2.txt" in f for f in files)
