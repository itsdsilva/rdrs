# Ransomware Detection and Response System (RDRS)

[![Python Version](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Defensive%20Security%20--%20Educational%20Use-green.svg)](#rules--responsible-use)
[![Tests](https://img.shields.io/badge/tests-40%20passed%20%7C%2090%25%20coverage-brightgreen.svg)](#automated-testing)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](#docker-deployment)

> **Classification:** Defensive Cybersecurity System &bull; Educational & Research Use Only.  
> **Detection Paradigm:** Rules-based behavioral correlation &mdash; zero machine learning training data or pre-labeled datasets required.

---

## 1. What You Are Building

**RDRS (Ransomware Detection and Response System)** is a defensive cybersecurity monitoring application that watches a computer's file system and processes to detect ransomware attacks in real time. 

Ransomware rapidly encrypts user files (making them appear as high-entropy random data) and mutates their file extensions (such as `.docx` becoming `.locked`). RDRS correlates real-time file system mutations, Shannon entropy analysis, and process heuristics over a sliding time window to produce an explainable threat score from **0 to 100**, escalates threat levels (**Normal**, **Warning**, **Critical**), preserves evidence in a secure quarantine vault, and automatically generates forensic incident reports in **JSON, CSV, HTML, and PDF**.

### Key Defensive Capabilities
- **Real-Time File Monitoring:** Uses `watchdog` to monitor creation, modification, deletion, and rename/move events with sub-millisecond latency.
- **Shannon Entropy Profiler:** Computes Shannon entropy ($0.0 \le H \le 8.0$) sampled across the first 64 KB of modified files to distinguish plain text from encrypted payloads.
- **Sliding Time Window:** Aggregates recent mutations over a configurable time window (default: 60s) using an efficient temporal deque.
- **Explainable Weighted Scoring:** Computes transparent threat scores using deterministic rules:
  - *Rapid Encryption Rate (Weight: 40)*
  - *Mass Rename / Extension Mutation (Weight: 30)*
  - *High Shannon Entropy (Weight: 25)*
  - *Process / System CPU Spike (Weight: 15)*
  - *Untrusted Program Heuristics (Weight: 10)*
- **Non-Destructive Evidence Quarantine:** On Critical score, copies affected files to `data/quarantine/<incident_id>/` without altering or deleting the originals.
- **Simulation Mode by Default:** If process mitigation is enabled, defensive actions are safely logged to an audit trail without terminating host processes.
- **Multi-Format Forensic Reporting:** Automatically exports incident documentation in **JSON, CSV, HTML, and ReportLab PDF**.
- **Interactive SOC Dashboard:** Dark-theme Security Operations Center dashboard built with Bootstrap 5.3 and real-time Chart.js telemetry.
- **RESTful API:** Modern FastAPI service exposing real-time operational status, queryable alert/event logs, on-demand scanning, and configuration updates.

---

## 2. Architecture & Module Overview

```mermaid
flowchart TD
    subgraph SENSORS ["Observation & Sensing Layer"]
        FS[Watchdog File Monitor] --> |File Events| EV[Event Normalizer]
        PM[psutil Process Monitor] --> |Process Snapshots| PS[Process State Cache]
        ENT[Shannon Entropy Engine] --> |64KB Sampled Bits/Byte| EV
    end

    subgraph ENGINE ["Detection & Response Engine"]
        EV --> WIN[Sliding Time Window 60s]
        WIN --> SIG[Threat Signal Aggregator]
        PS --> SIG
        SIG --> SCORE[Weighted Scoring Engine 0-100]
        SCORE -->|Normal / Warning / Critical| RESP[Incident Response Coordinator]
    end

    subgraph STORAGE ["Storage & Persistence Layer"]
        EV -.-> DB[(SQLite / SQLAlchemy 2.0)]
        PS -.-> DB
        SCORE -.-> DB
        RESP --> |Audit Trail| DB
        RESP --> |Evidence Copy| QUAR[data/quarantine/]
        RESP --> |Multi-Format Reports| REP[reports/ .json .csv .html .pdf]
    end

    subgraph INTERFACE ["Presentation & Operations Layer"]
        API[FastAPI REST API :8000] <--> DB
        API <--> SCORE
        DASH[SOC Web Dashboard] <--> API
    end
```

### Module Layout
```
rdrs/
  app/
    api/              # FastAPI REST endpoints & CORS routing
    core/             # Config loader, 5 rotating log sinks, Shannon entropy, Pydantic models
    dashboard/        # Dark-theme SOC Dashboard (HTML, Bootstrap 5.3, Chart.js)
    database/         # SQLAlchemy 2.0 models & SQLite thread-safe Store
    detectors/        # Watchdog file monitor, psutil process monitor, sliding engine, weighted scoring
    reports/          # Multi-format report generator (JSON, CSV, Jinja2 HTML, ReportLab PDF)
    main.py           # Core appliance entry point and service orchestrator
  tests/              # 40 unit & end-to-end integration tests (pytest)
  data/
    sandbox/          # Dedicated safe throwaway test folder
    quarantine/       # Preserved evidence vault
  logs/               # 5 rotating log sinks (system, events, alerts, errors, audit)
  reports/            # Generated forensic reports
  screenshots/        # Live detection demonstration screenshots
  simulator.py        # Safe attack simulation script (Section 15 of Build Guide)
  config.yaml         # System configuration & tunable detection thresholds
  Dockerfile          # Multi-platform container specification
  docker-compose.yml  # Docker Compose orchestration
  requirements.txt    # Python dependencies
  pyproject.toml      # Pytest configuration
  DESIGN_AND_EVALUATION.md # Design choices & false-positive evaluation write-up
  README.md           # Documentation
```

---

## 3. Quick Start & Setup

### Prerequisites
- Python 3.12 or newer
- Git

### 1. Clone & Set Up Virtual Environment
```bash
# Clone the repository
git clone https://github.com/itsdsilva/rdrs.git
cd rdrs

# Create virtual environment
python -m venv .venv

# Activate environment:
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1
# On Linux / macOS:
source .venv/bin/activate

# Install dependencies:
pip install -r requirements.txt
```

---

## 4. Running the System

### Option A: Run Detector with Web Dashboard & REST API
```bash
python -m app.main --api --port 8000
```
- **Live SOC Dashboard:** Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) in your browser.
- **Interactive OpenAPI Docs:** Open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### Option B: Monitor a Custom Directory
```bash
python -m app.main --watch ./data/sandbox --api
```

---

## 5. Safe Testing with the Attack Simulator

> **IMPORTANT:** Real malware must **never** be used. Testing is conducted using the dedicated safe script in `simulator.py`, operating exclusively on throwaway files in `data/sandbox/`.

### 1. Launch RDRS in Terminal 1
```bash
python -m app.main --api
```

### 2. Run the Simulated Attack in Terminal 2
```bash
python simulator.py --attack --count 50
```
**What happens during the simulation:**
1. Generates 50 throwaway text files in `data/sandbox/`.
2. Simulates cryptographic ransomware by overwriting each file with high-entropy pseudo-random bytes (`os.urandom(20000)`).
3. Mass-renames files to `.locked` extension.
4. RDRS detects the burst, elevates Threat Score to **Critical (80–100)**, logs security alerts, safely preserves evidence copies into `data/quarantine/`, and generates forensic reports in `reports/`.

### 3. Test Benign Baseline Activity
```bash
python simulator.py --benign --count 20
```
Demonstrates that normal, low-entropy office document editing maintains a **Normal** threat level ($0–10$).

---

## 6. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Health check, service status, and operational mode. |
| `GET` | `/status` | Real-time threat score, active level, avg entropy, sliding window counts, and system metrics. |
| `GET` | `/scores` | Query historical sliding-window threat score evaluations. |
| `GET` | `/alerts` | Query recent security alerts with optional `limit` and `level` filter. |
| `GET` | `/events` | Query recent file system events with optional `limit` and `event_type` filter. |
| `GET` | `/incidents` | Query full forensic incident records. |
| `GET` | `/incidents/{id}` | Retrieve specific incident details, affected files, and suspect process info. |
| `GET` | `/processes` | Inspect active running processes via `psutil`. |
| `GET` | `/stats` | Aggregated metrics and top modified files for dashboard telemetry. |
| `GET` | `/reports` | List generated forensic report files. |
| `GET` | `/reports/view/{fn}` | Render or view a generated forensic report inline in the browser. |
| `GET` | `/reports/download/{fn}` | Download report file (`.json`, `.csv`, `.html`, `.pdf`). |
| `POST` | `/scan` | Trigger an on-demand entropy scan across target folder. |
| `POST` | `/settings` | Dynamically update thresholds, weights, and simulation mode. |
| `GET` | `/` | Serves the interactive Security Operations Center (SOC) dashboard. |

---

## 7. Forensic Reports & Multi-Sink Logging

### Multi-Format Reports (`reports/`)
Every Critical incident triggers automated generation of:
1. **JSON (`.json`):** Machine-readable structured payload with timeline, score, rules, process metadata, and file lists.
2. **CSV (`.csv`):** Tabular event timeline and forensic inventory.
3. **HTML (`.html`):** Standalone, styled forensic report with dark-theme executive cards and remediation checklists.
4. **PDF (`.pdf`):** Formatted ReportLab forensic document ready for executive presentation.

### 5 Rotating Log Files (`logs/`)
- `system.log`: Core appliance startup, observer lifecycle, and configuration state.
- `events.log`: Normalized file mutations with timestamps and entropy values.
- `alerts.log`: Warning and Critical threshold alerts.
- `errors.log`: Runtime errors and exceptions.
- `audit.log`: Defensive quarantine records, simulated mitigation logs, and compliance audit trail.

---

## 8. Demonstration Screenshots

Live detection run executing `python simulator.py --attack --count 50` against `python -m app.main --api --port 8000`:

### Live SOC Dashboard (CRITICAL 100.0 / 100)
![SOC Dashboard Critical](screenshots/dashboard_critical.png)

### Console CRITICAL Escalation & Audit Trail
![Console Critical Escalation](screenshots/console_critical.png)

### Preserved Quarantine Evidence, Reports & Rotating Logs
![Quarantine Evidence and Reports](screenshots/quarantine_evidence.png)

### Generated Forensic Incident Report (HTML)
![Incident Forensic Report](screenshots/incident_report_html.png)

### FastAPI REST API Documentation (`/docs`)
![Swagger API Docs](screenshots/api_docs.png)

---

## 9. Automated Testing

The project includes 40 unit and integration tests with **90% code coverage**.

```bash
# Run all tests
pytest -v

# Run with test coverage report
pytest --cov=app --cov-report=term-missing
```

---

## 10. Docker Deployment

Deploy the full appliance with a single command:

```bash
# Start containerized RDRS
docker compose up -d

# View logs
docker compose logs -f

# Stop container
docker compose down
```

---

## 11. Rules & Responsible Use

- **Defensive Use Only:** This application is strictly an educational defensive monitoring tool.
- **No Malware:** Real ransomware, malicious payloads, or exploit code must never be introduced or executed.
- **Simulation Mode:** Mitigation actions (e.g. process termination) run in simulation mode by default; simulated actions are logged safely to the audit log.
