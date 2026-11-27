from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime
from typing import List

@dataclass
class FileEvent:
    event_type: str
    path: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    ext: str = ""

def make_event(event_type, path):
    p = Path(path)
    return FileEvent(event_type=event_type, path=str(path), ext=p.suffix.lower())
