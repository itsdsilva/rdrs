import argparse, time, os, shutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from app.core.entropy import load_config, file_entropy
from app.core.models import make_event
from app.database.store import Store
from app.detectors.detection_engine import DetectionEngine
from app.detectors.scoring import score_signals

class Handler(FileSystemEventHandler):
    def __init__(self, cfg, store, engine):
        self.cfg = cfg; self.store = store; self.engine = engine; self.count = 0
    def _handle(self, et, path):
        ev = make_event(et, path)
        self.store.add_event(ev)
        self.engine.add(ev)
        self.count += 1
        print("events:", self.count)
        sigs = self.engine.signals()
        score, level, fired = score_signals(sigs, self.cfg)
        if level == "Critical":
            files = [e.path for e in list(self.engine.events)]
            store.add_incident(score, level, files, "unknown")
            q = cfg["quarantine"]; os.makedirs(q, exist_ok=True)
            for f in files:
                if os.path.exists(f):
                    shutil.copy2(f, q)
            print("CRITICAL incident", score, fired)
    def on_created(self, e):
        if not e.is_directory: self._handle("created", e.src_path)
    def on_modified(self, e):
        if not e.is_directory: self._handle("modified", e.src_path)
    def on_deleted(self, e):
        if not e.is_directory: self._handle("deleted", e.src_path)
    def on_moved(self, e):
        if not e.is_directory: self._handle("moved", e.dest_path)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--watch", default=None)
    args = parser.parse_args()
    cfg = load_config("config.yaml")
    store = Store(cfg["database"])
    engine = DetectionEngine(cfg["window_seconds"])
    folders = [args.watch] if args.watch else cfg["watch"]["folders"]
    obs = Observer()
    h = Handler(cfg, store, engine)
    for f in folders:
        os.makedirs(f, exist_ok=True)
        obs.schedule(h, f, recursive=True)
    obs.start()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()

if __name__ == "__main__":
    main()
