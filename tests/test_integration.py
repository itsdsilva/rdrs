"""End-to-end integration test verifying the full detection and response pipeline."""

import os
import tempfile
from pathlib import Path

from app.core.config import AppConfig, save_config
from app.core.entropy import file_entropy
from app.core.models import FileEvent
from app.main import RDRSService


def test_end_to_end_ransomware_detection_pipeline():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        sandbox = root / "sandbox"
        quarantine = root / "quarantine"
        reports = root / "reports"
        db_path = root / "test_rdrs.db"
        cfg_path = root / "test_config.yaml"

        sandbox.mkdir()
        quarantine.mkdir()
        reports.mkdir()

        # Build test config with sensitive thresholds for rapid testing
        cfg = AppConfig(
            watch={"folders": [str(sandbox)], "recursive": True, "exclude_patterns": []},
            thresholds={
                "files_per_minute": 5,
                "renames": 5,
                "extension_changes": 3,
                "entropy_high": 7.5,
                "cpu_spike_percent": 90.0,
            },
            weights={
                "rapid_encryption": 40,
                "mass_rename": 30,
                "high_entropy": 25,
                "cpu_spike": 15,
                "unknown_program": 10,
            },
            window_seconds=60,
            simulation_mode=True,
            terminate_process=False,
            database=str(db_path),
            quarantine=str(quarantine),
            reports_dir=str(reports),
            logging={"directory": str(root / "logs"), "rotation": "10 MB", "retention": "1 day", "level": "DEBUG"},
        )
        save_config(cfg, str(cfg_path))

        # Instantiate service
        service = RDRSService(config_path=str(cfg_path))

        try:
            # 1. Create baseline files
            baseline_files = []
            for i in range(8):
                f = sandbox / f"user_doc_{i}.txt"
                f.write_text("Normal corporate memo content.\n" * 5)
                baseline_files.append(f)

            # 2. Simulate rapid ransomware burst:
            # High entropy overwrite + rename to .locked
            for f in baseline_files:
                f.write_bytes(os.urandom(10000))
                locked_path = f.with_suffix(".locked")
                f.rename(locked_path)

                ev_mod = FileEvent.create(
                    event_type="modified",
                    path=str(f),
                    entropy=file_entropy(locked_path),
                    size_bytes=10000,
                )
                service._handle_file_event(ev_mod)

                ev_ren = FileEvent.create(
                    event_type="moved",
                    path=str(locked_path),
                    old_path=str(f),
                    entropy=file_entropy(locked_path),
                    size_bytes=10000,
                )
                service._handle_file_event(ev_ren)

            # 3. Assertions on Database & Incident Response
            incidents = service.store.get_incidents(10)
            assert len(incidents) >= 1, "Expected at least 1 incident record created"

            inc = incidents[0]
            assert inc["level"] == "Critical", f"Expected Critical threat level, got: {inc['level']}"
            assert inc["score"] >= 70.0, f"Expected threat score >= 70, got: {inc['score']}"

            # 4. Verify Quarantine Preservation
            quarantine_folders = list(quarantine.glob("incident_*"))
            assert len(quarantine_folders) >= 1, "Expected incident quarantine directory created"
            quarantined_files = list(quarantine_folders[0].glob("*"))
            assert len(quarantined_files) > 0, "Expected preserved evidence copies in quarantine"

            # 5. Verify Original Files Untouched
            assert any(p.name.endswith(".locked") for p in sandbox.glob("*"))

            # 6. Verify Automated Report Generation
            json_reports = list(reports.glob("*.json"))
            csv_reports = list(reports.glob("*.csv"))
            html_reports = list(reports.glob("*.html"))
            pdf_reports = list(reports.glob("*.pdf"))

            assert len(json_reports) >= 1, "Expected JSON report generated"
            assert len(csv_reports) >= 1, "Expected CSV report generated"
            assert len(html_reports) >= 1, "Expected HTML report generated"
            assert len(pdf_reports) >= 1, "Expected PDF report generated"
        finally:
            service.store.close()
            from app.core.logger import shutdown_logging
            shutdown_logging()
