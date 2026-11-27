"""Structured logging setup using Loguru with rotating log files.

Maintains 5 distinct rotating logs as required by the Build Guide:
- system.log: Core service lifecycle, engine status, and configuration
- events.log: File system mutations and process state observations
- alerts.log: Threat alerts and threshold breaches
- errors.log: Errors and exceptions
- audit.log: Incident actions, quarantine records, and simulation logs
"""

import sys
from pathlib import Path
from typing import Optional
from loguru import logger

_INITIALIZED = False


def setup_logging(
    log_dir: str = "./logs",
    rotation: str = "10 MB",
    retention: str = "7 days",
    level: str = "INFO",
) -> None:
    """Configure Loguru multi-sink rotating logging."""
    global _INITIALIZED
    if _INITIALIZED:
        return

    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    # Reset default handlers
    logger.remove()

    # 1. Console Output (colored, concise)
    logger.add(
        sys.stderr,
        format="<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
        level=level,
        colorize=True,
    )

    # 2. System Log (General system lifecycle)
    logger.add(
        str(log_path / "system.log"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{line} - {message}",
        rotation=rotation,
        retention=retention,
        level="DEBUG",
        filter=lambda record: record["extra"].get("category", "system") == "system",
        enqueue=False,
    )

    # 3. Events Log (File and Process Events)
    logger.add(
        str(log_path / "events.log"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {message}",
        rotation=rotation,
        retention=retention,
        level="INFO",
        filter=lambda record: record["extra"].get("category") == "events",
        enqueue=False,
    )

    # 4. Alerts Log (Threat alerts and detections)
    logger.add(
        str(log_path / "alerts.log"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {message}",
        rotation=rotation,
        retention=retention,
        level="INFO",
        filter=lambda record: record["extra"].get("category") == "alerts",
        enqueue=False,
    )

    # 5. Errors Log (Error and Critical level events)
    logger.add(
        str(log_path / "errors.log"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{line} - {message}",
        rotation=rotation,
        retention=retention,
        level="ERROR",
        backtrace=True,
        diagnose=True,
        enqueue=False,
    )

    # 6. Audit Log (Security response actions, simulation records, evidence preservation)
    logger.add(
        str(log_path / "audit.log"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | AUDIT | {message}",
        rotation=rotation,
        retention=retention,
        level="INFO",
        filter=lambda record: record["extra"].get("category") == "audit",
        enqueue=False,
    )

    _INITIALIZED = True
    logger.bind(category="system").info("RDRS Logging initialized across all 5 rotating sinks.")


def shutdown_logging():
    """Release all file sinks for clean test and system shutdown."""
    global _INITIALIZED
    logger.remove()
    _INITIALIZED = False


def get_logger(category: str = "system"):
    """Return a logger bound to a specific category."""
    if not _INITIALIZED:
        setup_logging()
    return logger.bind(category=category)


def log_system(message: str, **kwargs):
    get_logger("system").info(message, **kwargs)


def log_event(message: str, **kwargs):
    get_logger("events").info(message, **kwargs)


def log_alert(message: str, **kwargs):
    get_logger("alerts").warning(message, **kwargs)


def log_error(message: str, **kwargs):
    get_logger("system").error(message, **kwargs)


def log_audit(message: str, **kwargs):
    get_logger("audit").info(message, **kwargs)
