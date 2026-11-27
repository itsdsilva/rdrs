"""Unit tests for multi-format forensic incident report generation."""

import json
import os
import tempfile
from pathlib import Path
from app.reports.generator import ReportGenerator


def test_reports_generation_all_formats():
    with tempfile.TemporaryDirectory() as tmpdir:
        generator = ReportGenerator(output_dir=tmpdir)

        fake_incident = {
            "id": 42,
            "timestamp": "2026-11-27T19:30:00Z",
            "score": 95.0,
            "level": "Critical",
            "affected_files": [
                "/sandbox/document1.locked",
                "/sandbox/document2.locked",
                "/sandbox/database.locked",
            ],
            "suspect_process": {
                "pid": 9999,
                "name": "malicious_script.exe",
                "cpu_percent": 88.5,
                "memory_percent": 15.2,
                "mitigation": {"action": "simulated_kill", "simulated": True},
            },
            "recommendations": [
                "Network Isolation: Disconnect infected host from network.",
                "Quarantine: Inspect preserved evidence in sandbox.",
                "Restore: Restore files from immutable backup.",
            ],
        }

        # 1. JSON Report
        json_path = generator.generate_json_report(fake_incident)
        assert Path(json_path).exists()
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert data["incident"]["id"] == 42
            assert data["incident"]["score"] == 95.0

        # 2. CSV Report
        csv_path = generator.generate_csv_report(fake_incident)
        assert Path(csv_path).exists()
        with open(csv_path, "r", encoding="utf-8") as f:
            content = f.read()
            assert "RDRS INCIDENT REPORT" in content
            assert "document1.locked" in content

        # 3. HTML Report
        html_path = generator.generate_html_report(fake_incident)
        assert Path(html_path).exists()
        with open(html_path, "r", encoding="utf-8") as f:
            content = f.read()
            assert "RDRS Incident Forensic Report" in content
            assert "95.0 / 100" in content
            assert "malicious_script.exe" in content

        # 4. PDF Report
        pdf_path = generator.generate_pdf_report(fake_incident)
        assert Path(pdf_path).exists()
        assert Path(pdf_path).stat().st_size > 1000  # Non-empty valid PDF

        # 5. List reports
        all_reps = generator.list_reports()
        assert len(all_reps) >= 4
        formats = {r["format"] for r in all_reps}
        assert {"JSON", "CSV", "HTML", "PDF"}.issubset(formats)
