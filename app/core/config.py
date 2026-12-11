"""Configuration loading, validation and schema definition."""

from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml
from pydantic import BaseModel, Field


class WatchConfig(BaseModel):
    folders: List[str] = Field(default_factory=lambda: ["./data/sandbox"])
    recursive: bool = True
    exclude_patterns: List[str] = Field(default_factory=lambda: ["*.tmp", "*.crdownload"])


class ThresholdsConfig(BaseModel):
    files_per_minute: int = 20
    renames: int = 10
    extension_changes: int = 5
    entropy_high: float = 7.5
    cpu_spike_percent: float = 70.0


class WeightsConfig(BaseModel):
    rapid_encryption: int = 40
    mass_rename: int = 30
    high_entropy: int = 25
    cpu_spike: int = 15
    unknown_program: int = 10


class LoggingConfig(BaseModel):
    directory: str = "./logs"
    rotation: str = "10 MB"
    retention: str = "7 days"
    level: str = "INFO"


class AppConfig(BaseModel):
    watch: WatchConfig = Field(default_factory=WatchConfig)
    thresholds: ThresholdsConfig = Field(default_factory=ThresholdsConfig)
    weights: WeightsConfig = Field(default_factory=WeightsConfig)
    window_seconds: int = 60
    simulation_mode: bool = True
    terminate_process: bool = False
    database: str = "./data/rdrs.db"
    quarantine: str = "./data/quarantine"
    reports_dir: str = "./reports"
    suspicious_extensions: List[str] = Field(
        default_factory=lambda: [
            ".locked",
            ".crypto",
            ".crypted",
            ".enc",
            ".wnry",
            ".ransom",
            ".encrypted",
            ".dark",
            ".payme",
        ]
    )
    trusted_processes: List[str] = Field(
        default_factory=lambda: [
            "explorer.exe",
            "svchost.exe",
            "python.exe",
            "code.exe",
            "cmd.exe",
            "powershell.exe",
            "System",
            "System Idle Process",
            "Registry",
        ]
    )
    logging: LoggingConfig = Field(default_factory=LoggingConfig)

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()


def load_config(path: str = "config.yaml") -> AppConfig:
    """Load and validate configuration from YAML file."""
    config_path = Path(path)
    if not config_path.exists():
        # Fall back to default
        return AppConfig()

    with open(config_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    return AppConfig.model_validate(data)


def save_config(config: AppConfig, path: str = "config.yaml") -> None:
    """Save configuration to YAML file."""
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    with open(config_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config.model_dump(), f, default_flow_style=False, sort_keys=False)
