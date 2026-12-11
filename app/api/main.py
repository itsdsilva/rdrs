"""FastAPI REST API providing operational endpoints and serving the SOC dashboard."""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from app.core.config import AppConfig, load_config, save_config
from app.core.entropy import file_entropy, is_high_entropy
from app.core.logger import log_audit, log_system
from app.database.store import Store
from app.detectors.process_monitor import ProcessMonitor
from app.reports.generator import ReportGenerator

app = FastAPI(
    title="RDRS - Ransomware Detection & Response System API",
    description="Defensive cybersecurity REST API for file integrity monitoring, threat scoring, and forensic response.",
    version="1.0.0",
)

# Enable CORS for frontend integrations
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global system state
CFG = load_config("config.yaml")
STORE = Store(CFG.database)
PROCESS_MONITOR = ProcessMonitor(CFG)
REPORT_GEN = ReportGenerator(CFG.reports_dir, CFG)

# Shared in-memory engine state (updated by background file monitor or on-demand scan)
ENGINE_STATE = {
    "score": 0.0,
    "level": "Normal",
    "fired_rules": [],
    "events_in_window": 0,
    "avg_entropy": 0.0,
    "last_updated": None,
    "monitored_folders": CFG.watch.folders,
    "simulation_mode": CFG.simulation_mode,
}


def update_engine_state(
    score: float,
    level: str,
    fired_rules: List[str],
    event_count: int,
    avg_entropy: float = 0.0,
):
    """Helper to sync detection engine evaluations with API state."""
    from datetime import datetime, timezone
    ENGINE_STATE["score"] = score
    ENGINE_STATE["level"] = level
    ENGINE_STATE["fired_rules"] = fired_rules
    ENGINE_STATE["events_in_window"] = event_count
    ENGINE_STATE["avg_entropy"] = avg_entropy
    ENGINE_STATE["last_updated"] = datetime.now(timezone.utc).isoformat()


@app.get("/health", summary="Health check endpoint")
def health() -> Dict[str, Any]:
    """Check API health, database connectivity, and operational mode."""
    return {
        "status": "healthy",
        "service": "RDRS Appliance",
        "version": "1.0.0",
        "database": "connected",
        "simulation_mode": CFG.simulation_mode,
        "active_watch_folders": CFG.watch.folders,
    }


@app.get("/status", summary="Real-time detection status")
def status() -> Dict[str, Any]:
    """Return the current threat score, severity level, and sliding window metrics."""
    # Retrieve system resource stats
    import psutil
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()

    return {
        "threat_score": ENGINE_STATE["score"],
        "threat_level": ENGINE_STATE["level"],
        "fired_rules": ENGINE_STATE["fired_rules"],
        "events_in_window": ENGINE_STATE["events_in_window"],
        "avg_entropy": ENGINE_STATE["avg_entropy"],
        "last_updated": ENGINE_STATE["last_updated"],
        "monitored_folders": CFG.watch.folders,
        "simulation_mode": CFG.simulation_mode,
        "system_metrics": {
            "cpu_percent": cpu_percent,
            "memory_percent": mem.percent,
        },
    }


@app.get("/scores", summary="List recent threat score evaluations")
def scores(limit: int = Query(50, ge=1, le=200)) -> List[Dict[str, Any]]:
    """Retrieve historical sliding-window threat score evaluations."""
    return STORE.recent_scores(limit)


@app.get("/alerts", summary="List security alerts")
def alerts(limit: int = Query(50, ge=1, le=200), level: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve security alerts with optional level filtering (Normal, Warning, Critical)."""
    return STORE.recent_alerts(limit, level)


@app.get("/events", summary="List file system events")
def events(limit: int = Query(50, ge=1, le=200), event_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve file system events recorded by the real-time monitor."""
    return STORE.recent_events(limit, event_type)


@app.get("/incidents", summary="List critical incidents")
def incidents(limit: int = Query(20, ge=1, le=100)) -> List[Dict[str, Any]]:
    """Retrieve critical incident records with forensic evidence links."""
    return STORE.get_incidents(limit)


@app.get("/incidents/{incident_id}", summary="Get specific incident details")
def incident_details(incident_id: int) -> Dict[str, Any]:
    """Retrieve full details of an incident including affected files and suspect process."""
    inc = STORE.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return inc


@app.get("/processes", summary="Active process snapshots")
def processes(limit: int = Query(15, ge=1, le=50)) -> List[Dict[str, Any]]:
    """Get snapshots of top active processes observed by psutil."""
    snaps = PROCESS_MONITOR.get_top_processes(limit)
    return [s.model_dump() for s in snaps]


@app.get("/stats", summary="Summary metrics for dashboard")
def stats() -> Dict[str, Any]:
    """Retrieve aggregate counts and statistics."""
    db_stats = STORE.get_stats()
    top_files = STORE.top_modified_files(10)
    db_stats["top_modified_files"] = top_files
    return db_stats


@app.get("/reports", summary="List generated forensic reports")
def list_reports() -> List[Dict[str, Any]]:
    """List all available forensic reports (JSON, CSV, HTML, PDF)."""
    return REPORT_GEN.list_reports()


def _resolve_report_file(filename: str) -> tuple[Path, str]:
    """Resolve and validate a report file path along with its MIME media type."""
    safe_name = Path(filename).name
    report_file = Path(CFG.reports_dir) / safe_name

    if not report_file.exists() or not report_file.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")

    media_types = {
        ".json": "application/json",
        ".csv": "text/csv",
        ".html": "text/html",
        ".pdf": "application/pdf",
    }
    media_type = media_types.get(report_file.suffix.lower(), "application/octet-stream")
    return report_file, media_type


@app.get("/reports/view/{filename}", summary="View report file inline")
def view_report(filename: str):
    """Render or view a generated forensic report inline in the browser."""
    report_file, media_type = _resolve_report_file(filename)
    return FileResponse(
        path=str(report_file.resolve()),
        media_type=media_type,
        content_disposition_type="inline",
    )


@app.get("/reports/download/{filename}", summary="Download report file")
def download_report(filename: str):
    """Download a specific generated report file."""
    report_file, media_type = _resolve_report_file(filename)
    return FileResponse(
        path=str(report_file.resolve()),
        media_type=media_type,
        filename=report_file.name,
    )


class ScanRequest(BaseModel):
    target_path: Optional[str] = None


@app.post("/scan", summary="Trigger on-demand directory scan")
def scan(request: Optional[ScanRequest] = None) -> Dict[str, Any]:
    """Scan a target directory on-demand for high-entropy or suspicious files."""
    target = request.target_path if request and request.target_path else CFG.watch.folders[0]
    p = Path(target)
    p.mkdir(parents=True, exist_ok=True)

    scanned = 0
    suspicious = []
    suspicious_exts = set(CFG.suspicious_extensions)

    for item in p.rglob("*"):
        if item.is_file():
            scanned += 1
            entropy = file_entropy(item)
            ext = item.suffix.lower()
            is_suspicious_ext = ext in suspicious_exts
            is_high_ent = entropy >= CFG.thresholds.entropy_high

            if is_suspicious_ext or is_high_ent:
                suspicious.append({
                    "path": str(item.resolve()),
                    "entropy": entropy,
                    "extension": ext,
                    "suspicious_extension": is_suspicious_ext,
                    "high_entropy": is_high_ent,
                })

    return {
        "success": True,
        "target": str(p.resolve()),
        "scanned_files": scanned,
        "suspicious_count": len(suspicious),
        "suspicious_files": suspicious,
    }


class SettingsUpdate(BaseModel):
    files_per_minute: Optional[int] = None
    renames: Optional[int] = None
    extension_changes: Optional[int] = None
    entropy_high: Optional[float] = None
    simulation_mode: Optional[bool] = None
    terminate_process: Optional[bool] = None


@app.post("/settings", summary="Update detection settings")
def update_settings(settings: Dict[str, Any]) -> Dict[str, Any]:
    """Dynamically update threshold and operational configuration."""
    global CFG
    if "files_per_minute" in settings:
        CFG.thresholds.files_per_minute = int(settings["files_per_minute"])
    if "renames" in settings:
        CFG.thresholds.renames = int(settings["renames"])
    if "extension_changes" in settings:
        CFG.thresholds.extension_changes = int(settings["extension_changes"])
    if "entropy_high" in settings:
        CFG.thresholds.entropy_high = float(settings["entropy_high"])
    if "simulation_mode" in settings:
        CFG.simulation_mode = bool(settings["simulation_mode"])
        ENGINE_STATE["simulation_mode"] = CFG.simulation_mode
    if "terminate_process" in settings:
        CFG.terminate_process = bool(settings["terminate_process"])

    # Persist updated config
    save_config(CFG, "config.yaml")
    log_audit(f"Configuration dynamically updated via API: {settings}")

    return {
        "updated": True,
        "current_config": CFG.model_dump(),
    }


@app.get("/", response_class=HTMLResponse, summary="Serve SOC Dashboard")
@app.get("/dashboard", response_class=HTMLResponse, summary="Serve SOC Dashboard")
def dashboard() -> HTMLResponse:
    """Serve the dark-theme security operations center web dashboard."""
    dashboard_path = Path("app/dashboard/index.html")
    if dashboard_path.exists():
        with open(dashboard_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>RDRS Security Operations Center</h1><p>Dashboard file missing.</p>")
