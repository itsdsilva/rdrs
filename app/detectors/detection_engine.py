"""Sliding time-window detection engine analyzing file events and signals."""

from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional
import os

from app.core.config import AppConfig
from app.core.entropy import file_entropy
from app.core.models import FileEvent, ThreatSignals


class DetectionEngine:
    """Maintains a sliding window of file events and extracts heuristic threat signals."""

    def __init__(self, window_seconds: int = 60, config: Optional[AppConfig] = None):
        self.window_seconds = window_seconds
        self.config = config or AppConfig()
        self.events: Deque[FileEvent] = deque()

    def add(self, ev: FileEvent) -> None:
        """Add a new file event to the sliding window and prune expired events."""
        # Calculate entropy if not already set and file exists on disk
        if ev.entropy == 0.0 and ev.event_type in ("created", "modified"):
            if os.path.exists(ev.path):
                ev.entropy = file_entropy(ev.path)

        self.events.append(ev)
        self.prune()

    def prune(self, current_time: Optional[datetime] = None) -> None:
        """Discard events older than the sliding window threshold."""
        now = current_time or datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.window_seconds)

        while self.events:
            ev = self.events[0]
            # Ensure timezone awareness compatibility
            ev_ts = ev.timestamp
            if ev_ts.tzinfo is None:
                ev_ts = ev_ts.replace(tzinfo=timezone.utc)

            if ev_ts < cutoff:
                self.events.popleft()
            else:
                break

    def get_window_events(self) -> List[FileEvent]:
        """Return all active events currently in the sliding window."""
        self.prune()
        return list(self.events)

    def get_affected_files(self) -> List[str]:
        """Return list of distinct file paths involved in the current window."""
        self.prune()
        paths = []
        for e in self.events:
            if e.path not in paths:
                paths.append(e.path)
            if e.old_path and e.old_path not in paths:
                paths.append(e.old_path)
        return paths

    def signals(
        self,
        cpu_spike: bool = False,
        unknown_program: bool = False,
        current_time: Optional[datetime] = None,
    ) -> ThreatSignals:
        """Aggregate sliding window events into normalized threat signals."""
        self.prune(current_time)
        events_list = list(self.events)

        if not events_list:
            return ThreatSignals(
                files_per_minute=0,
                renames=0,
                extension_changes=0,
                avg_entropy=0.0,
                cpu_spike=cpu_spike,
                unknown_program=unknown_program,
                details={},
            )

        modified = [e for e in events_list if e.event_type in ("created", "modified")]
        renames = [e for e in events_list if e.event_type == "moved"]

        # Track extension changes:
        # 1. Renames where old extension differs from new extension
        # 2. Any event whose extension matches known ransomware extensions
        suspicious_exts = set(ext.lower() for ext in self.config.suspicious_extensions)
        ext_change_count = 0
        changed_extensions_list = []

        for e in events_list:
            if e.event_type == "deleted":
                continue
            is_change = False
            if e.old_ext is not None and e.ext != e.old_ext:
                is_change = True
            elif e.ext in suspicious_exts:
                is_change = True

            if is_change:
                ext_change_count += 1
                if e.ext:
                    changed_extensions_list.append(e.ext)

        # Calculate average entropy across the most recent 20 newly written/moved files
        # so an active encryption burst isn't diluted by earlier benign activity in the window
        entropy_candidates = [e for e in events_list if e.event_type in ("created", "modified", "moved") and e.entropy > 0.0]
        recent_entropies = [e.entropy for e in entropy_candidates[-20:]]
        avg_ent = round(sum(recent_entropies) / len(recent_entropies), 2) if recent_entropies else 0.0

        # Files per minute rate:
        # Scale the modified count in the window to a per-minute rate
        rate_multiplier = 60.0 / max(1, self.window_seconds)
        files_per_min = int(round(len(modified) * rate_multiplier))

        return ThreatSignals(
            files_per_minute=files_per_min,
            renames=len(renames),
            extension_changes=ext_change_count,
            avg_entropy=avg_ent,
            cpu_spike=cpu_spike,
            unknown_program=unknown_program,
            details={
                "window_events_count": len(events_list),
                "modified_count": len(modified),
                "renames_count": len(renames),
                "high_entropy_count": sum(1 for ent in recent_entropies if ent >= self.config.thresholds.entropy_high),
                "detected_extensions": list(set(changed_extensions_list)),
            },
        )
