"""Incident response coordinator: evidence preservation, quarantine, and audit logging."""

import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import AppConfig
from app.core.logger import log_alert, log_audit, log_system
from app.core.models import ProcessSnapshot, ScoreResult
from app.database.store import Store
from app.detectors.process_monitor import ProcessMonitor


class IncidentResponder:
    """Orchestrates defensive containment, evidence quarantine, and incident logging."""

    def __init__(self, config: AppConfig, store: Store, process_monitor: Optional[ProcessMonitor] = None):
        self.config = config
        self.store = store
        self.process_monitor = process_monitor or ProcessMonitor(config)
        self.report_generator = None  # Injected to prevent circular imports
        self.last_critical_time: float = 0.0
        self.cooldown_seconds: float = 10.0  # Debounce duplicate incident triggers

    def set_report_generator(self, generator):
        self.report_generator = generator

    def handle_detection(
        self,
        score_res: ScoreResult,
        affected_files: List[str],
        suspect: Optional[ProcessSnapshot] = None,
        force: bool = False,
    ) -> Optional[int]:
        """Process a score evaluation, creating alerts, quarantine copies, and incident records."""
        if score_res.level == "Normal":
            return None

        # 1. Warning & Critical: Log and record Alert
        msg = (
            f"Threat Alert: Level [{score_res.level.upper()}] with Threat Score {score_res.score:.1f}. "
            f"Fired Rules: {', '.join(score_res.fired_rules)}"
        )
        log_alert(msg)

        suspect_pid = suspect.pid if suspect else None
        suspect_name = suspect.name if suspect else "unknown"

        alert_id = self.store.add_alert(
            score=score_res.score,
            level=score_res.level,
            message=msg,
            fired_rules=score_res.fired_rules,
            suspect_pid=suspect_pid,
            suspect_name=suspect_name,
        )

        if score_res.level != "Critical":
            return None

        # Cooldown check to prevent cascading duplicates in rapid bursts
        now = time.time()
        if not force and (now - self.last_critical_time < self.cooldown_seconds):
            return None
        self.last_critical_time = now

        # 2. Critical Incident Response
        log_audit(f"CRITICAL INCIDENT INITIATED. Threat Score: {score_res.score:.1f}. Fired Rules: {score_res.fired_rules}")

        # Quarantine: Copy evidence files to dedicated incident quarantine folder
        quarantine_root = Path(self.config.quarantine)
        quarantine_root.mkdir(parents=True, exist_ok=True)

        incident_timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        incident_quarantine_dir = quarantine_root / f"incident_{incident_timestamp}"
        incident_quarantine_dir.mkdir(parents=True, exist_ok=True)

        quarantined_files: List[str] = []
        for file_path in affected_files:
            p = Path(file_path)
            if p.is_file():
                try:
                    dest = incident_quarantine_dir / p.name
                    if dest.exists():
                        dest = incident_quarantine_dir / f"{dest.stem}_{len(quarantined_files)}{dest.suffix}"
                    shutil.copy2(str(p), str(dest))
                    quarantined_files.append(str(dest.resolve()))
                except Exception as e:
                    log_audit(f"Failed to copy evidence file {file_path} to quarantine: {e}")

        log_audit(
            f"Evidence preserved: {len(quarantined_files)} files copied to quarantine directory: "
            f"{incident_quarantine_dir}. Original files remain untouched."
        )

        # Handle process mitigation (simulated or logged)
        mitigation_result = self.process_monitor.handle_mitigation(suspect)

        # Build suspect process dictionary
        proc_data = suspect.model_dump() if suspect else {"name": "unknown", "pid": 0}
        proc_data["mitigation"] = mitigation_result

        # Actionable defensive recommendations
        recommendations = [
            "Network Isolation: Isolate this endpoint immediately to prevent lateral ransomware spread.",
            "Process Containment: Verify and terminate the suspect process tree if verified malicious.",
            "Evidence Analysis: Examine quarantined artifact copies in an isolated sandbox environment.",
            "Backup Restoration: Restore affected user directories from the latest offline/immutable snapshot.",
            "Credential Rotation: Rotate local and domain credentials potentially exposed to the suspect process.",
        ]

        # Record Incident in Database
        incident_id = self.store.add_incident(
            score=score_res.score,
            level=score_res.level,
            files=affected_files,
            process=proc_data,
            quarantined_files=quarantined_files,
            recommendations=recommendations,
        )

        log_audit(f"Incident #{incident_id} successfully created and committed to database.")

        # Generate incident reports (JSON, CSV, HTML, PDF)
        if self.report_generator:
            try:
                incident_record = self.store.get_incident(incident_id)
                if incident_record:
                    generated = self.report_generator.generate_all_reports(incident_record)
                    log_audit(f"Automated incident reports generated for Incident #{incident_id}: {list(generated.keys())}")
            except Exception as e:
                log_audit(f"Failed to generate automated incident reports for Incident #{incident_id}: {e}")

        return incident_id
