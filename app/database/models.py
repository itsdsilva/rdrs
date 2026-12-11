"""SQLAlchemy declarative models for RDRS database storage."""

from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class EventModel(Base):
    """File system event storage."""
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(50), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    old_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    ext: Mapped[str] = mapped_column(String(50), default="")
    old_ext: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    entropy: Mapped[float] = mapped_column(Float, default=0.0)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )


class ProcessSnapshotModel(Base):
    """Process state snapshot captured via psutil."""
    __tablename__ = "process_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pid: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    cpu_percent: Mapped[float] = mapped_column(Float, default=0.0)
    memory_percent: Mapped[float] = mapped_column(Float, default=0.0)
    num_threads: Mapped[int] = mapped_column(Integer, default=1)
    exe: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    parent_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    disk_writes: Mapped[int] = mapped_column(Integer, default=0)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )


class AlertModel(Base):
    """Detection alert records."""
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    level: Mapped[str] = mapped_column(String(50), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    fired_rules: Mapped[str] = mapped_column(Text, default="[]")  # JSON encoded list
    suspect_pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    suspect_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)


class IncidentModel(Base):
    """Full incident record for Critical threats."""
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    level: Mapped[str] = mapped_column(String(50), nullable=False)
    affected_files: Mapped[str] = mapped_column(Text, default="[]")  # JSON encoded list
    suspect_process: Mapped[str] = mapped_column(Text, default="{}")  # JSON encoded dict
    quarantined_files: Mapped[str] = mapped_column(Text, default="[]")  # JSON encoded list
    recommendations: Mapped[str] = mapped_column(Text, default="[]")  # JSON encoded list
    status: Mapped[str] = mapped_column(String(50), default="Active")


class AuditLogModel(Base):
    """Security audit records of defensive actions taken."""
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)


class ScoreModel(Base):
    """Threat score history evaluated over sliding time windows."""
    __tablename__ = "scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    level: Mapped[str] = mapped_column(String(50), nullable=False)
    fired_rules: Mapped[str] = mapped_column(Text, default="[]")
    files_per_minute: Mapped[int] = mapped_column(Integer, default=0)
    renames: Mapped[int] = mapped_column(Integer, default=0)
    extension_changes: Mapped[int] = mapped_column(Integer, default=0)
    avg_entropy: Mapped[float] = mapped_column(Float, default=0.0)
