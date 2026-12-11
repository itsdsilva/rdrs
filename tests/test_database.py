"""Unit tests for SQLAlchemy SQLite database persistence."""

import tempfile
from pathlib import Path
from app.core.models import FileEvent, ProcessSnapshot
from app.database.store import Store


def test_store_lifecycle():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        store = Store(str(db_path))

        try:
            # 1. Add file events
            ev1 = FileEvent.create("created", "/test/file1.txt", entropy=2.5, size_bytes=100)
            ev2 = FileEvent.create("modified", "/test/file1.txt", entropy=7.9, size_bytes=20000)
            ev_id1 = store.add_event(ev1)
            ev_id2 = store.add_event(ev2)
            assert ev_id1 is not None
            assert ev_id2 is not None

            recent_evs = store.recent_events(limit=10)
            assert len(recent_evs) == 2

            # 2. Add process snapshot
            snap = ProcessSnapshot(
                pid=1234,
                name="test_worker.exe",
                cpu_percent=45.2,
                memory_percent=12.1,
                num_threads=4,
                exe="/bin/test_worker.exe",
                disk_writes=50000,
            )
            snap_id = store.add_process_snapshot(snap)
            assert snap_id is not None
            procs = store.recent_processes(limit=5)
            assert len(procs) == 1
            assert procs[0]["pid"] == 1234

            # 3. Add alert
            alert_id = store.add_alert(
                score=85.0,
                level="Critical",
                message="Ransomware burst detected",
                fired_rules=["rapid_encryption", "high_entropy"],
                suspect_pid=1234,
                suspect_name="test_worker.exe",
            )
            assert alert_id is not None
            alerts = store.recent_alerts(limit=5)
            assert len(alerts) == 1
            assert alerts[0]["level"] == "Critical"

            # 4. Add incident
            inc_id = store.add_incident(
                score=90.0,
                level="Critical",
                files=["/test/file1.txt"],
                process={"pid": 1234, "name": "test_worker.exe"},
                quarantined_files=["/data/quarantine/file1.txt"],
            )
            assert inc_id == 1
            inc = store.get_incident(inc_id)
            assert inc is not None
            assert inc["score"] == 90.0
            assert inc["affected_files"] == ["/test/file1.txt"]

            # 5. Add score record
            score_id = store.add_score(
                score=85.0,
                level="Critical",
                fired_rules=["rapid_encryption", "high_entropy"],
                files_per_minute=25,
                renames=12,
                extension_changes=12,
                avg_entropy=7.9,
            )
            assert score_id is not None
            scores = store.recent_scores(limit=5)
            assert len(scores) == 1
            assert scores[0]["score"] == 85.0

            # 6. Top modified files & Stats
            top_files = store.top_modified_files(limit=5)
            assert len(top_files) == 1
            assert top_files[0]["count"] == 2

            stats = store.get_stats()
            assert stats["total_events"] == 2
            assert stats["total_alerts"] == 1
            assert stats["total_incidents"] == 1
            assert stats["critical_alerts"] == 1
        finally:
            store.close()
