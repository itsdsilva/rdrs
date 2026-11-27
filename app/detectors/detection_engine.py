from collections import deque
from datetime import datetime, timedelta
import os
from app.core.entropy import file_entropy
from app.core.models import FileEvent

class DetectionEngine:
    def __init__(self, window=60):
        self.window = window
        self.events = deque()

    def add(self, ev: FileEvent):
        self.events.append(ev)
        self._prune()

    def _prune(self):
        cutoff = datetime.utcnow() - timedelta(seconds=self.window)
        while self.events and self.events[0].timestamp < cutoff:
            self.events.popleft()

    def signals(self):
        now = datetime.utcnow()
        window_events = [e for e in self.events if (now - e.timestamp).total_seconds() <= self.window]
        modified = [e for e in window_events if e.event_type in ("created","modified")]
        renames = [e for e in window_events if e.event_type == "moved"]
        ext_changes = 0
        for e in renames:
            # detect suffix change not tracked here; count renames as proxy
            pass
        # extension changes: count events whose ext differs from original (approx)
        entropies = [file_entropy(e.path) for e in modified if os.path.exists(e.path)]
        avg_ent = sum(entropies)/len(entropies) if entropies else 0.0
        files_per_min = len(modified)
        return {
            "files_per_minute": files_per_min,
            "renames": len(renames),
            "extension_changes": len(renames),
            "avg_entropy": avg_ent,
        }
