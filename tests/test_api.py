"""Unit and integration tests for FastAPI REST API endpoints."""

from pathlib import Path
from fastapi.testclient import TestClient
from app.api.main import app, update_engine_state, STORE, REPORT_GEN


client = TestClient(app)


def test_api_health():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "RDRS Appliance"


def test_api_status():
    update_engine_state(score=85.0, level="Critical", fired_rules=["rapid_encryption"], event_count=35)
    response = client.get("/status")
    assert response.status_code == 200
    data = response.json()
    assert data["threat_score"] == 85.0
    assert data["threat_level"] == "Critical"
    assert "rapid_encryption" in data["fired_rules"]
    assert "system_metrics" in data


def test_api_alerts_and_events():
    res_alerts = client.get("/alerts?limit=10&level=Critical")
    assert res_alerts.status_code == 200
    assert isinstance(res_alerts.json(), list)

    res_events = client.get("/events?limit=10&event_type=created")
    assert res_events.status_code == 200
    assert isinstance(res_events.json(), list)


def test_api_incidents():
    inc_id = STORE.add_incident(
        score=88.0,
        level="Critical",
        files=["/data/test_target.txt"],
        process={"name": "test_agent.exe", "pid": 4321},
    )
    res_list = client.get("/incidents?limit=5")
    assert res_list.status_code == 200
    assert len(res_list.json()) >= 1

    res_single = client.get(f"/incidents/{inc_id}")
    assert res_single.status_code == 200
    assert res_single.json()["id"] == inc_id

    res_404 = client.get("/incidents/9999999")
    assert res_404.status_code == 404


def test_api_reports_download():
    # Generate a sample report to download
    fake_inc = {"id": 999, "score": 90.0, "level": "Critical", "affected_files": [], "suspect_process": {}}
    json_path = Path(REPORT_GEN.generate_json_report(fake_inc, "incident_test_api_rep.json"))
    try:
        res_reports = client.get("/reports")
        assert res_reports.status_code == 200
        assert isinstance(res_reports.json(), list)
        assert any(r["filename"] == "incident_test_api_rep.json" for r in res_reports.json())

        res_view = client.get("/reports/view/incident_test_api_rep.json")
        assert res_view.status_code == 200
        assert res_view.json()["incident"]["id"] == 999

        res_dl = client.get("/reports/download/incident_test_api_rep.json")
        assert res_dl.status_code == 200
        assert res_dl.json()["incident"]["id"] == 999

        res_dl_404 = client.get("/reports/download/non_existent_report_xyz.pdf")
        assert res_dl_404.status_code == 404
    finally:
        if json_path.exists():
            json_path.unlink()


def test_api_scores():
    res_scores = client.get("/scores?limit=5")
    assert res_scores.status_code == 200
    assert isinstance(res_scores.json(), list)


def test_api_processes_and_stats():
    res_proc = client.get("/processes?limit=5")
    assert res_proc.status_code == 200
    assert isinstance(res_proc.json(), list)

    res_stats = client.get("/stats")
    assert res_stats.status_code == 200
    data = res_stats.json()
    assert "total_events" in data
    assert "total_alerts" in data


def test_api_scan(tmp_path):
    # Create a suspicious high-entropy .locked file and scan tmp_path
    import os
    suspicious_file = tmp_path / "payload.locked"
    suspicious_file.write_bytes(os.urandom(5000))
    response = client.post("/scan", json={"target_path": str(tmp_path)})
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["scanned_files"] == 1
    assert data["suspicious_count"] == 1


def test_api_settings_update():
    cfg_path = Path("config.yaml")
    original_cfg = cfg_path.read_text(encoding="utf-8") if cfg_path.exists() else None
    try:
        response = client.post(
            "/settings",
            json={
                "files_per_minute": 25,
                "renames": 12,
                "extension_changes": 6,
                "entropy_high": 7.6,
                "simulation_mode": True,
                "terminate_process": False,
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["updated"] is True
        assert data["current_config"]["thresholds"]["files_per_minute"] == 25
    finally:
        if original_cfg is not None:
            cfg_path.write_text(original_cfg, encoding="utf-8")


def test_api_dashboard_html():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "RDRS" in response.text

    response_dash = client.get("/dashboard")
    assert response_dash.status_code == 200
