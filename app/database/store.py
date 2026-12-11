"""Database storage manager using SQLAlchemy and SQLite."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from sqlalchemy import create_engine, desc, func, select
from sqlalchemy.orm import scoped_session, sessionmaker

from app.core.models import AlertRecord, FileEvent, IncidentRecord, ProcessSnapshot
from app.database.models import (
    AlertModel,
    AuditLogModel,
    Base,
    EventModel,
    IncidentModel,
    ProcessSnapshotModel,
    ScoreModel,
)


class Store:
    """Thread-safe persistence layer for events, processes, alerts, and incidents."""

    def __init__(self, db_path: str = "./data/rdrs.db"):
        self.db_path = str(Path(db_path))
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        sqlite_url = f"sqlite:///{self.db_path}"
        self.engine = create_engine(
            sqlite_url,
            connect_args={"check_same_thread": False},
            echo=False,
        )
        self.session_factory = sessionmaker(bind=self.engine)
        self.Session = scoped_session(self.session_factory)

        # Create all tables if they don't exist
        Base.metadata.create_all(self.engine)

    def _get_session(self):
        return self.Session()

    def close(self) -> None:
        """Close active sessions and dispose SQLite connection pool."""
        self.Session.remove()
        self.engine.dispose()

    def add_event(self, ev: FileEvent) -> int:
        """Store a FileEvent in the database."""
        session = self._get_session()
        try:
            model = EventModel(
                type=ev.event_type,
                path=ev.path,
                old_path=ev.old_path,
                ext=ev.ext,
                old_ext=ev.old_ext,
                entropy=ev.entropy,
                size_bytes=ev.size_bytes,
                timestamp=ev.timestamp,
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def add_process_snapshot(self, snap: ProcessSnapshot) -> int:
        """Store a ProcessSnapshot in the database."""
        session = self._get_session()
        try:
            model = ProcessSnapshotModel(
                pid=snap.pid,
                name=snap.name,
                cpu_percent=snap.cpu_percent,
                memory_percent=snap.memory_percent,
                num_threads=snap.num_threads,
                exe=snap.exe,
                parent_name=snap.parent_name,
                disk_writes=snap.disk_writes,
                timestamp=snap.timestamp,
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def add_alert(
        self,
        score: float,
        level: str,
        message: str,
        fired_rules: Optional[List[str]] = None,
        suspect_pid: Optional[int] = None,
        suspect_name: Optional[str] = None,
    ) -> int:
        """Store an alert record."""
        session = self._get_session()
        try:
            model = AlertModel(
                score=score,
                level=level,
                message=message,
                fired_rules=json.dumps(fired_rules or []),
                suspect_pid=suspect_pid,
                suspect_name=suspect_name,
                timestamp=datetime.now(timezone.utc),
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def add_incident(
        self,
        score: float,
        level: str,
        files: List[str],
        process: Union[str, Dict[str, Any]],
        quarantined_files: Optional[List[str]] = None,
        recommendations: Optional[List[str]] = None,
    ) -> int:
        """Store a Critical incident with full forensic details."""
        session = self._get_session()
        try:
            if hasattr(process, "model_dump"):
                proc_data = process.model_dump(mode="json")
            elif isinstance(process, dict):
                proc_data = process
            else:
                proc_data = {"name": str(process)}

            recs = recommendations or [
                "Isolate affected endpoint from network immediately.",
                "Review quarantined evidence in secure sandbox.",
                "Restore affected user files from secure offline backup.",
                "Inspect suspect process lineage and scheduled tasks.",
            ]
            model = IncidentModel(
                timestamp=datetime.now(timezone.utc),
                score=score,
                level=level,
                affected_files=json.dumps(files, default=str),
                suspect_process=json.dumps(proc_data, default=str),
                quarantined_files=json.dumps(quarantined_files or [], default=str),
                recommendations=json.dumps(recs, default=str),
                status="Active",
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def add_audit(self, action: str, details: str) -> int:
        """Store an audit entry."""
        session = self._get_session()
        try:
            model = AuditLogModel(
                timestamp=datetime.now(timezone.utc),
                action=action,
                details=details,
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def add_score(
        self,
        score: float,
        level: str,
        fired_rules: Optional[List[str]] = None,
        files_per_minute: int = 0,
        renames: int = 0,
        extension_changes: int = 0,
        avg_entropy: float = 0.0,
    ) -> int:
        """Store an evaluated threat score snapshot."""
        session = self._get_session()
        try:
            model = ScoreModel(
                timestamp=datetime.now(timezone.utc),
                score=score,
                level=level,
                fired_rules=json.dumps(fired_rules or []),
                files_per_minute=files_per_minute,
                renames=renames,
                extension_changes=extension_changes,
                avg_entropy=avg_entropy,
            )
            session.add(model)
            session.commit()
            return model.id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def recent_scores(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent threat score evaluations."""
        session = self._get_session()
        try:
            stmt = select(ScoreModel).order_by(desc(ScoreModel.id)).limit(limit)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                    "score": r.score,
                    "level": r.level,
                    "fired_rules": json.loads(r.fired_rules or "[]"),
                    "files_per_minute": r.files_per_minute,
                    "renames": r.renames,
                    "extension_changes": r.extension_changes,
                    "avg_entropy": r.avg_entropy,
                }
                for r in rows
            ]
        finally:
            session.close()

    def recent_events(
        self,
        limit: int = 50,
        event_type: Optional[str] = None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """Retrieve recent file system events."""
        limit_val = kwargs.get("n", limit)
        session = self._get_session()
        try:
            stmt = select(EventModel).order_by(desc(EventModel.id))
            if event_type:
                stmt = stmt.where(EventModel.type == event_type)
            stmt = stmt.limit(limit_val)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "type": r.type,
                    "path": r.path,
                    "old_path": r.old_path,
                    "ext": r.ext,
                    "old_ext": r.old_ext,
                    "entropy": r.entropy,
                    "size_bytes": r.size_bytes,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                }
                for r in rows
            ]
        finally:
            session.close()

    def recent_alerts(
        self,
        limit: int = 50,
        level: Optional[str] = None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """Retrieve recent alerts."""
        limit_val = kwargs.get("n", limit)
        session = self._get_session()
        try:
            stmt = select(AlertModel).order_by(desc(AlertModel.id))
            if level:
                stmt = stmt.where(AlertModel.level == level)
            stmt = stmt.limit(limit_val)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                    "score": r.score,
                    "level": r.level,
                    "message": r.message,
                    "fired_rules": json.loads(r.fired_rules or "[]"),
                    "suspect_pid": r.suspect_pid,
                    "suspect_name": r.suspect_name,
                }
                for r in rows
            ]
        finally:
            session.close()

    def get_incidents(self, n: int = 20, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Retrieve recent incident records."""
        limit_val = limit if limit is not None else n
        session = self._get_session()
        try:
            stmt = select(IncidentModel).order_by(desc(IncidentModel.id)).limit(limit_val)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                    "score": r.score,
                    "level": r.level,
                    "affected_files": json.loads(r.affected_files or "[]"),
                    "suspect_process": json.loads(r.suspect_process or "{}"),
                    "quarantined_files": json.loads(r.quarantined_files or "[]"),
                    "recommendations": json.loads(r.recommendations or "[]"),
                    "status": r.status,
                }
                for r in rows
            ]
        finally:
            session.close()

    def get_incident(self, incident_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a specific incident by ID."""
        session = self._get_session()
        try:
            stmt = select(IncidentModel).where(IncidentModel.id == incident_id)
            r = session.scalars(stmt).first()
            if not r:
                return None
            return {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "score": r.score,
                "level": r.level,
                "affected_files": json.loads(r.affected_files or "[]"),
                "suspect_process": json.loads(r.suspect_process or "{}"),
                "quarantined_files": json.loads(r.quarantined_files or "[]"),
                "recommendations": json.loads(r.recommendations or "[]"),
                "status": r.status,
            }
        finally:
            session.close()

    def recent_processes(self, n: int = 50, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Retrieve recent process snapshots."""
        limit_val = limit if limit is not None else n
        session = self._get_session()
        try:
            stmt = select(ProcessSnapshotModel).order_by(desc(ProcessSnapshotModel.id)).limit(limit_val)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "pid": r.pid,
                    "name": r.name,
                    "cpu_percent": r.cpu_percent,
                    "memory_percent": r.memory_percent,
                    "num_threads": r.num_threads,
                    "exe": r.exe,
                    "parent_name": r.parent_name,
                    "disk_writes": r.disk_writes,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                }
                for r in rows
            ]
        finally:
            session.close()

    def top_modified_files(self, n: int = 10, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Return the top most frequently modified files."""
        limit_val = limit if limit is not None else n
        session = self._get_session()
        try:
            stmt = (
                select(EventModel.path, func.count(EventModel.id).label("mod_count"), func.max(EventModel.entropy).label("max_entropy"))
                .where(EventModel.type.in_(["created", "modified", "moved"]))
                .group_by(EventModel.path)
                .order_by(desc("mod_count"))
                .limit(limit_val)
            )
            rows = session.execute(stmt).all()
            return [
                {"path": r[0], "count": r[1], "max_entropy": round(r[2] or 0.0, 2)}
                for r in rows
            ]
        finally:
            session.close()

    def get_stats(self) -> Dict[str, Any]:
        """Aggregate summary counts and metrics for the dashboard."""
        session = self._get_session()
        try:
            total_events = session.scalar(select(func.count(EventModel.id))) or 0
            total_alerts = session.scalar(select(func.count(AlertModel.id))) or 0
            total_incidents = session.scalar(select(func.count(IncidentModel.id))) or 0

            critical_alerts = (
                session.scalar(select(func.count(AlertModel.id)).where(AlertModel.level == "Critical"))
                or 0
            )
            warning_alerts = (
                session.scalar(select(func.count(AlertModel.id)).where(AlertModel.level == "Warning"))
                or 0
            )

            # Event types breakdown
            type_counts = {}
            for t in ["created", "modified", "moved", "deleted"]:
                cnt = session.scalar(select(func.count(EventModel.id)).where(EventModel.type == t)) or 0
                type_counts[t] = cnt

            return {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "total_incidents": total_incidents,
                "critical_alerts": critical_alerts,
                "warning_alerts": warning_alerts,
                "events_by_type": type_counts,
            }
        finally:
            session.close()
