from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import yaml, os, json
from app.core.entropy import load_config, shannon_entropy

app = FastAPI()
CFG = load_config("config.yaml")
STORE = None
try:
    from app.database.store import Store
    STORE = Store(CFG["database"])
except Exception:
    pass
ENGINE_STATE = {"score": 0, "level": "Normal", "events": 0}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/status")
def status():
    return ENGINE_STATE

@app.get("/alerts")
def alerts():
    return []

@app.get("/events")
def events():
    if STORE:
        return STORE.recent_events()
    return []

@app.get("/reports")
def reports():
    return []

@app.post("/scan")
def scan():
    return {"scanned": True}

@app.post("/settings")
def settings(s: dict):
    return {"updated": True}

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return open("app/dashboard/index.html").read() if os.path.exists("app/dashboard/index.html") else "<h1>RDRS</h1>"
