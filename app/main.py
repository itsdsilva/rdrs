"""Main program entry point for RDRS (Ransomware Detection & Response System)."""

import argparse
import os
import sys
import threading
import time
from pathlib import Path
from typing import Optional

import uvicorn

from app.api.main import app as fastapi_app, update_engine_state
from app.core.config import AppConfig, load_config
from app.core.logger import log_audit, log_error, log_event, log_system, setup_logging
from app.core.models import FileEvent
from app.database.store import Store
from app.detectors.detection_engine import DetectionEngine
from app.detectors.file_monitor import FileMonitor
from app.detectors.incident_response import IncidentResponder
from app.detectors.process_monitor import ProcessMonitor
from app.detectors.scoring import evaluate_signals, score_signals
from app.reports.generator import ReportGenerator


class RDRSService:
    """Core detection daemon orchestrating monitoring, detection, scoring, and containment."""

    def __init__(self, config_path: str = "config.yaml", watch_folder: Optional[str] = None):
        self.cfg: AppConfig = load_config(config_path)
        if watch_folder:
            self.cfg.watch.folders = [watch_folder]

        # 1. Initialize rotating multi-sink logger
        setup_logging(
            log_dir=self.cfg.logging.directory,
            rotation=self.cfg.logging.rotation,
            retention=self.cfg.logging.retention,
            level=self.cfg.logging.level,
        )

        # 2. Database storage
        self.store = Store(self.cfg.database)

        # 3. Detection engine & Process Monitor
        self.engine = DetectionEngine(
            window_seconds=self.cfg.window_seconds,
            config=self.cfg,
        )
        self.process_monitor = ProcessMonitor(self.cfg)

        # 4. Forensic Report Generator & Incident Responder
        self.report_generator = ReportGenerator(
            output_dir=self.cfg.reports_dir,
            config=self.cfg,
        )
        self.responder = IncidentResponder(
            config=self.cfg,
            store=self.store,
            process_monitor=self.process_monitor,
        )
        self.responder.set_report_generator(self.report_generator)

        # 5. File system watcher
        self.monitor = FileMonitor(
            config=self.cfg,
            on_event_callback=self._handle_file_event,
            watch_folders=self.cfg.watch.folders,
        )

        self.event_count = 0
        self._last_proc_scan = 0.0
        self._cached_suspect = None
        self._cached_cpu_spike = False

        log_system(f"RDRS Appliance initialized in {'SIMULATION' if self.cfg.simulation_mode else 'LIVE'} mode.")

    def _handle_file_event(self, ev: FileEvent) -> None:
        """Pipeline callback executed for every real-time file system mutation."""
        try:
            self.event_count += 1

            # Persist event in database
            self.store.add_event(ev)

            # Add to sliding detection window
            self.engine.add(ev)

            # Throttle full process scans to once every 3 seconds to keep event loop instant
            now = time.time()
            if now - self._last_proc_scan > 3.0:
                self._cached_cpu_spike = self.process_monitor.check_cpu_spike()
                self._cached_suspect = self.process_monitor.find_suspect_process()
                if self._cached_suspect:
                    self.store.add_process_snapshot(self._cached_suspect)
                self._last_proc_scan = now

            cpu_spike = self._cached_cpu_spike
            suspect = self._cached_suspect

            trusted_names = {p.lower() for p in self.cfg.trusted_processes}
            unknown_program = bool(suspect and suspect.name.lower() not in trusted_names)

            # Calculate signals and evaluate rule-based threat score
            signals = self.engine.signals(
                cpu_spike=cpu_spike,
                unknown_program=unknown_program,
            )
            score_res = evaluate_signals(signals, self.cfg)

            # Persist score snapshot on non-zero scores or periodic intervals
            if score_res.score > 0 or self.event_count % 5 == 1:
                self.store.add_score(
                    score=score_res.score,
                    level=score_res.level,
                    fired_rules=score_res.fired_rules,
                    files_per_minute=signals.files_per_minute,
                    renames=signals.renames,
                    extension_changes=signals.extension_changes,
                    avg_entropy=signals.avg_entropy,
                )

            # Synchronize state with API & Dashboard
            update_engine_state(
                score=score_res.score,
                level=score_res.level,
                fired_rules=score_res.fired_rules,
                event_count=len(self.engine.events),
                avg_entropy=signals.avg_entropy,
            )

            # Real-time console output
            status_color = "\033[92m" if score_res.level == "Normal" else ("\033[93m" if score_res.level == "Warning" else "\033[91m")
            reset_color = "\033[0m"
            fired_str = f" | Rules: {', '.join(score_res.fired_rules)}" if score_res.fired_rules else ""

            print(
                f"[EVENTS: {self.event_count}] {status_color}[{score_res.level.upper()}] Threat Score: {score_res.score:.1f}{reset_color} "
                f"({ev.event_type.upper()}: {Path(ev.path).name}){fired_str}"
            )

            # Trigger automated incident response and quarantine on Warning/Critical
            if score_res.level in ("Warning", "Critical"):
                affected = self.engine.get_affected_files()
                self.responder.handle_detection(score_res, affected, suspect)

        except Exception as e:
            log_error(f"Error processing file event: {e}")

    def start(self) -> None:
        """Start the background file monitor."""
        self.monitor.start()

    def stop(self) -> None:
        """Clean shutdown of monitoring threads."""
        self.monitor.stop()


def run_api_server(host: str = "0.0.0.0", port: int = 8000):
    """Run the FastAPI application via uvicorn in a support thread."""
    config = uvicorn.Config(fastapi_app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    server.run()


def main():
    parser = argparse.ArgumentParser(description="Ransomware Detection & Response System (RDRS)")
    parser.add_argument("--watch", default=None, help="Directory path to monitor (overrides config.yaml)")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--api", action="store_true", help="Launch FastAPI REST API & Dashboard alongside detector")
    parser.add_argument("--port", type=int, default=8000, help="Port for REST API (default: 8000)")
    args = parser.parse_args()

    service = RDRSService(config_path=args.config, watch_folder=args.watch)
    service.start()

    if args.api:
        api_thread = threading.Thread(target=run_api_server, kwargs={"port": args.port}, daemon=True)
        api_thread.start()
        print(f"\n[*] RDRS REST API & SOC Dashboard running at http://127.0.0.1:{args.port}\n")

    print(f"[*] RDRS active. Watching: {service.cfg.watch.folders}. Press Ctrl+C to terminate.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down RDRS monitor...")
        service.stop()
        print("[*] RDRS cleanly terminated.")


if __name__ == "__main__":
    main()
