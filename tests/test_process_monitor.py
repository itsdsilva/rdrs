"""Unit tests for process monitor and defensive mitigation."""

import os
import psutil
from app.core.config import AppConfig
from app.core.models import ProcessSnapshot
from app.detectors.process_monitor import ProcessMonitor


def test_process_monitor_snapshot_current_process():
    pm = ProcessMonitor()
    current_proc = psutil.Process(os.getpid())
    snap = pm.snapshot_process(current_proc)

    assert snap is not None
    assert snap.pid == os.getpid()
    assert isinstance(snap.cpu_percent, float)
    assert isinstance(snap.memory_percent, float)


def test_process_monitor_get_top_processes():
    pm = ProcessMonitor()
    procs = pm.get_top_processes(limit=5)
    assert len(procs) > 0
    assert all(isinstance(p, ProcessSnapshot) for p in procs)
    assert all(p.pid not in (0, 4) for p in procs)


def test_process_monitor_excludes_kernel_idle():
    pm = ProcessMonitor()
    assert pm._is_kernel_pseudo_process(0, "System Idle Process") is True
    assert pm._is_kernel_pseudo_process(4, "System") is True
    assert pm._is_kernel_pseudo_process(1234, "notepad.exe") is False


def test_process_monitor_simulation_mitigation():
    cfg = AppConfig(simulation_mode=True, terminate_process=True)
    pm = ProcessMonitor(cfg)

    # In simulation mode, handle_mitigation MUST NOT terminate the process
    fake_snap = ProcessSnapshot(
        pid=os.getpid(),  # Current test process PID
        name="pytest.exe",
    )
    result = pm.handle_mitigation(fake_snap)
    assert result["simulated"] is True
    assert result["action"] == "simulated_kill"
    assert "SIMULATION MODE" in result["message"]

    # Verify current process is still running alive!
    assert psutil.pid_exists(os.getpid())
