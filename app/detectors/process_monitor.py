"""Process monitoring and suspect identification using psutil."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import psutil
from loguru import logger

from app.core.config import AppConfig
from app.core.logger import log_audit, log_system
from app.core.models import ProcessSnapshot


class ProcessMonitor:
    """Collects process metrics, detects anomalous process activity, and handles mitigation."""

    def __init__(self, config: Optional[AppConfig] = None):
        self.config = config or AppConfig()

    def snapshot_process(self, proc: psutil.Process) -> Optional[ProcessSnapshot]:
        """Safely extract process metadata, gracefully handling AccessDenied or NoSuchProcess."""
        try:
            with proc.oneshot():
                pid = proc.pid
                name = proc.name()
                cpu_pct = proc.cpu_percent(interval=None)
                mem_pct = proc.memory_percent()
                num_threads = proc.num_threads()

                try:
                    exe = proc.exe()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    exe = None

                try:
                    cmdline = " ".join(proc.cmdline())
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    cmdline = None

                try:
                    username = proc.username()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    username = None

                parent_pid = None
                parent_name = None
                try:
                    parent = proc.parent()
                    if parent:
                        parent_pid = parent.pid
                        parent_name = parent.name()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    pass

                disk_writes = 0
                try:
                    io = proc.io_counters()
                    disk_writes = io.write_bytes
                except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError, OSError):
                    disk_writes = 0

                return ProcessSnapshot(
                    pid=pid,
                    name=name,
                    cpu_percent=round(cpu_pct, 2),
                    memory_percent=round(mem_pct, 2),
                    num_threads=num_threads,
                    exe=exe,
                    cmdline=cmdline,
                    username=username,
                    parent_pid=parent_pid,
                    parent_name=parent_name,
                    disk_writes=disk_writes,
                    timestamp=datetime.now(timezone.utc),
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def get_top_processes(self, limit: int = 15) -> List[ProcessSnapshot]:
        """Return snapshots of top active processes sorted by CPU / disk activity."""
        candidates = []
        try:
            for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
                try:
                    candidates.append((p.info.get('cpu_percent') or 0.0, p))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            return []

        candidates.sort(key=lambda x: x[0], reverse=True)
        snapshots = []
        for _, p in candidates[:limit]:
            snap = self.snapshot_process(p)
            if snap:
                snapshots.append(snap)
        return snapshots

    def find_suspect_process(self) -> Optional[ProcessSnapshot]:
        """Heuristically identify the most suspect process currently executing.

        Batched and optimized: iterates process summaries and only snapshots the candidate.
        """
        trusted = {p.lower() for p in self.config.trusted_processes}
        candidates = []

        try:
            for p in psutil.process_iter(['pid', 'name', 'cpu_percent']):
                try:
                    info = p.info
                    name = info.get('name') or ''
                    is_untrusted = name.lower() not in trusted
                    cpu = info.get('cpu_percent') or 0.0
                    candidates.append((is_untrusted, cpu, p))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            return None

        if not candidates:
            return None

        # Sort untrusted first, then highest CPU
        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        top_proc = candidates[0][2]
        return self.snapshot_process(top_proc)

    def check_cpu_spike(self) -> bool:
        """Check if overall system CPU utilization exceeds the configured threshold."""
        try:
            total_cpu = psutil.cpu_percent(interval=None)
            return total_cpu >= self.config.thresholds.cpu_spike_percent
        except Exception:
            return False

    def handle_mitigation(self, suspect: Optional[ProcessSnapshot]) -> Dict[str, Any]:
        """Execute or simulate process mitigation based on configuration."""
        if not suspect:
            return {"action": "none", "reason": "No suspect process identified"}

        simulation = self.config.simulation_mode
        terminate = self.config.terminate_process

        if simulation or not terminate:
            msg = (
                f"[SIMULATION MODE] Defensive action simulated: Would terminate suspect process "
                f"PID {suspect.pid} ({suspect.name}). System remains defensive and harmless."
            )
            log_audit(msg)
            return {
                "action": "simulated_kill",
                "pid": suspect.pid,
                "name": suspect.name,
                "simulated": True,
                "message": msg,
            }

        # Real termination only if explicitly enabled AND simulation mode disabled
        try:
            proc = psutil.Process(suspect.pid)
            proc.terminate()
            msg = f"Defensive action executed: Terminated process PID {suspect.pid} ({suspect.name})"
            log_audit(msg)
            return {
                "action": "terminated",
                "pid": suspect.pid,
                "name": suspect.name,
                "simulated": False,
                "message": msg,
            }
        except Exception as e:
            msg = f"Failed to terminate process PID {suspect.pid}: {e}"
            log_audit(msg)
            return {
                "action": "failed",
                "pid": suspect.pid,
                "name": suspect.name,
                "simulated": False,
                "message": msg,
            }
