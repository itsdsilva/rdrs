"""Core data models and schemas for RDRS."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class FileEvent(BaseModel):
    """Normalized file system event."""
    event_type: str = Field(..., description="created, modified, deleted, or moved")
    path: str = Field(..., description="Target file path")
    old_path: Optional[str] = Field(default=None, description="Previous file path for moved events")
    ext: str = Field(default="", description="Target file extension including dot")
    old_ext: Optional[str] = Field(default=None, description="Original file extension before rename")
    entropy: float = Field(default=0.0, description="Shannon entropy (0.0 to 8.0)")
    size_bytes: int = Field(default=0, description="Size in bytes at time of event")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @classmethod
    def create(
        cls,
        event_type: str,
        path: str,
        old_path: Optional[str] = None,
        entropy: float = 0.0,
        size_bytes: int = 0,
        timestamp: Optional[datetime] = None,
    ) -> "FileEvent":
        p = Path(path)
        ext = p.suffix.lower()
        old_ext = Path(old_path).suffix.lower() if old_path else None
        return cls(
            event_type=event_type,
            path=str(p.resolve() if p.exists() else p),
            old_path=str(Path(old_path).resolve()) if old_path else None,
            ext=ext,
            old_ext=old_ext,
            entropy=entropy,
            size_bytes=size_bytes,
            timestamp=timestamp or datetime.now(timezone.utc),
        )


def make_event(
    event_type: str,
    path: str,
    old_path: Optional[str] = None,
    entropy: float = 0.0,
    size_bytes: int = 0,
) -> FileEvent:
    """Helper factory function for backward compatibility."""
    return FileEvent.create(
        event_type=event_type,
        path=path,
        old_path=old_path,
        entropy=entropy,
        size_bytes=size_bytes,
    )


class ProcessSnapshot(BaseModel):
    """Snapshot of process metadata captured via psutil."""
    pid: int
    name: str
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    num_threads: int = 1
    exe: Optional[str] = None
    cmdline: Optional[str] = None
    username: Optional[str] = None
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    disk_writes: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ThreatSignals(BaseModel):
    """Aggregated detection signals across the sliding time window."""
    files_per_minute: int = 0
    renames: int = 0
    extension_changes: int = 0
    avg_entropy: float = 0.0
    cpu_spike: bool = False
    unknown_program: bool = False
    details: Dict[str, Any] = Field(default_factory=dict)


class ScoreResult(BaseModel):
    """Evaluation output from the rule-based scoring engine."""
    score: float = Field(..., ge=0.0, le=100.0)
    level: str = Field(..., description="Normal (0-39), Warning (40-69), Critical (70-100)")
    fired_rules: List[str] = Field(default_factory=list)
    breakdown: Dict[str, int] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AlertRecord(BaseModel):
    """Security alert generated when score exceeds baseline."""
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    score: float
    level: str
    message: str
    fired_rules: List[str] = Field(default_factory=list)
    suspect_pid: Optional[int] = None
    suspect_name: Optional[str] = None


class IncidentRecord(BaseModel):
    """Full incident record for Critical threats."""
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    score: float
    level: str
    affected_files: List[str] = Field(default_factory=list)
    suspect_process: Dict[str, Any] = Field(default_factory=dict)
    quarantined_files: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    status: str = "Active"
