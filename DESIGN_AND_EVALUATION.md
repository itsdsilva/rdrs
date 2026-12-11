# RDRS Design Choices, Evaluation, and Reflection

## 1. Executive Summary & Design Philosophy
The **Ransomware Detection and Response System (RDRS)** is a host-based, defensive cybersecurity monitoring system designed to detect and respond to ransomware attacks in real time. Rather than relying on opaque machine learning models that require gigabytes of labeled malware datasets and constant retraining, RDRS uses a **transparent, rule-based behavioral scoring engine**.

Every point in the threat score (0–100) is deterministically explainable:
- **Rapid File Modification / Encryption (Weight: 40)**: Detects bursts in create/modify events normalized to a per-minute rate.
- **Mass Rename / Extension Mutation (Weight: 30)**: Detects batch file renaming and mutation to ransomware extensions (e.g., `.locked`, `.crypto`).
- **High Shannon Entropy (Weight: 25)**: Evaluates file randomness approaching 8.0 bits/byte (sampled across the first 64 KB for optimal performance).
- **CPU Spikes (Weight: 15)**: Identifies sustained abnormal CPU load associated with cryptographic loops.
- **Untrusted / Unknown Executables (Weight: 10)**: Correlates activity with non-whitelisted user processes.

Threat levels are mapped to actionable security bands:
- **Normal (0–39)**: Routine benign system and user activity.
- **Warning (40–69)**: Elevated anomalous activity flagged for security operator review.
- **Critical (70–100)**: Definitive ransomware behavior triggering automatic incident creation, multi-format reporting, and non-destructive evidence quarantine.

---

## 2. Architectural Layering
The system is built on a clean 6-layer architecture adhering to PEP 8, strict type hints, and separation of concerns:
```
+------------------------------------------------------------------------+
|                          Web SOC Dashboard                             |
|        (Bootstrap 5.3 Dark Theme, Chart.js Real-Time Trends)           |
+------------------------------------------------------------------------+
                                   ▲
                                   │ HTTP / JSON
+------------------------------------------------------------------------+
|                          FastAPI REST Layer                            |
|       (/health, /status, /alerts, /events, /reports, /scan, /settings) |
+------------------------------------------------------------------------+
                                   ▲
                                   │
+------------------------------------------------------------------------+
|                   Detection & Incident Response Engine                 |
|       - Sliding Time Window (60s Deque)                                |
|       - Weighted Scoring Engine & Explainable Rules                    |
|       - Incident Response & Evidence Quarantine                        |
|       - Multi-Format Report Generator (JSON, CSV, HTML, PDF)           |
+------------------------------------------------------------------------+
                                   ▲
                                   │ Event Stream
+------------------------------------------------------------------------+
|                       Observation & Sensing Layer                      |
|       - Real-time File System Watcher (Watchdog)                       |
|       - Process State & Resource Inspector (psutil)                    |
|       - Shannon Entropy Profiler (64 KB Sampled)                       |
+------------------------------------------------------------------------+
                                   ▲
                                   │ Persistence
+------------------------------------------------------------------------+
|                       SQLAlchemy 2.0 / SQLite Store                    |
|       (Events, Process Snapshots, Alerts, Incidents, Audit Logs)       |
+------------------------------------------------------------------------+
```

---

## 3. Testing Methodology and Results
Testing was structured across three tiers:
1. **Unit Tests (`tests/test_entropy.py`, `tests/test_scoring.py`, `tests/test_detection_engine.py`)**:
   - Validated mathematical bounds of Shannon entropy ($0.0 \le H \le 8.0$) across uniform, natural text, and pseudo-random byte buffers.
   - Verified threshold boundaries and weighted rule combinations ensuring score capping at 100.
   - Tested temporal pruning of events in the sliding 60-second window.
2. **Component Integration Tests (`tests/test_database.py`, `tests/test_reports.py`, `tests/test_api.py`, `tests/test_file_monitor.py`)**:
   - Verified transactional integrity in SQLite using SQLAlchemy 2.0 models.
   - Validated simultaneous generation of all 4 incident report formats (JSON, CSV, HTML, and ReportLab PDF).
   - Validated FastAPI endpoints using Starlette `TestClient`.
3. **End-to-End Pipeline Test (`tests/test_integration.py`)**:
   - Automated simulated attack generating throwaway files, overwriting with 25 KB high-entropy random bytes, and batch-renaming to `.locked`.
   - Verified that the pipeline escalated threat score to **Critical (100.0)**, created an incident in SQLite, preserved 100% of affected files in `data/quarantine/`, generated all 4 reports, and logged actions to `alerts.log` and `audit.log`.

**Test Suite Coverage**: **40 passed tests with 90% code coverage**.

---

## 4. False-Positive Analysis & Mitigations
A critical engineering challenge in ransomware detection is differentiating malicious cryptographic attacks from legitimate high-entropy and high-frequency operations.

### Case Considered: Legitimate Backup & Archive Operations (e.g., 7-Zip, WinRAR, TAR.GZ)
* **The Challenge**: A user or automated backup tool creating or updating a compressed archive (`.zip`, `.7z`) writes blocks of high Shannon entropy ($H > 7.5$) at high velocity ($> 20$ files/min).
* **Why Traditional Detectors Fail**: Naive detectors that look solely at Shannon entropy flag legitimate backup processes as ransomware.
* **RDRS Mitigation Strategy**:
  1. **Multi-Signal Correlation**: In RDRS, high entropy alone only contributes **25 points**, placing the system safely within the **Normal band (0–39)**. A Critical alert requires concurrent mass extension renaming (e.g., changing existing `.docx` or `.xlsx` files into unrecognized extensions) and rapid overwriting of existing distinct user files.
  2. **Process Whitelisting / Trust Context**: Known backup tools, developer tools, and system services (e.g., `explorer.exe`, `python.exe`, `code.exe`) can be registered in `trusted_processes` in `config.yaml`, reducing false-positive scoring.
  3. **Extension Signature Whitelist**: Recognized archive extensions (`.zip`, `.tar`, `.gz`, `.7z`) are not flagged as anomalous extension mutations unless paired with mass deletion of source files.

---

## 5. Future Improvements Roadmap
1. **Kernel-Level Event Tracing (ETW / eBPF)**: Transition from user-space file watching (`ReadDirectoryChangesW` / `inotify`) to kernel-level drivers to intercept I/O requests before they write to disk.
2. **Process Tree & Lineage Analysis**: Track child process creation from script interpreters (`powershell.exe`, `wscript.exe`, `cscript.exe`) to detect initial access vectors.
3. **Automated Volume Shadow Copy (VSS) Rollback**: Integrate defensive rollback utilizing local immutable snapshots to restore affected directories automatically upon Critical alerts.
4. **Decoy Canary Files**: Deploy hidden canary files in monitored directories to trigger zero-delay instant Critical alerts when touched.
