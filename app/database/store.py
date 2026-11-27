import os, sqlite3
from datetime import datetime
from pathlib import Path

class Store:
    def __init__(self, db_path):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, type TEXT, path TEXT, ts TEXT, ext TEXT)")
        self.conn.execute("CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, ts TEXT, score REAL, level TEXT, files TEXT, process TEXT)")
        self.conn.commit()

    def add_event(self, ev):
        self.conn.execute("INSERT INTO events(type,path,ts,ext) VALUES (?,?,?,?)", (ev.event_type, ev.path, ev.timestamp.isoformat(), ev.ext))
        self.conn.commit()

    def add_incident(self, score, level, files, process):
        self.conn.execute("INSERT INTO incidents(ts,score,level,files,process) VALUES (?,?,?,?,?)", (datetime.utcnow().isoformat(), score, level, ",".join(files), process))
        self.conn.commit()
        return self.conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    def recent_events(self, n=50):
        return self.conn.execute("SELECT type,path,ts,ext FROM events ORDER BY id DESC LIMIT ?", (n,)).fetchall()
