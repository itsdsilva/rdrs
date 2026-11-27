"""Rule-based weighted threat scoring engine.

Transparent, deterministic, and explainable scoring mapping behavioral signals
to threat levels: Normal (0-39), Warning (40-69), Critical (70-100).
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple, Union

from app.core.config import AppConfig
from app.core.models import ScoreResult, ThreatSignals


def score_signals(
    signals: Union[ThreatSignals, Dict[str, Any]],
    cfg: Union[AppConfig, Dict[str, Any]],
) -> Tuple[float, str, List[str]]:
    """Compute weighted threat score (0-100), severity level, and fired rules.

    Maintains backward compatibility with tuple return: (score, level, fired_rules).
    """
    result = evaluate_signals(signals, cfg)
    return result.score, result.level, result.fired_rules


def evaluate_signals(
    signals: Union[ThreatSignals, Dict[str, Any]],
    cfg: Union[AppConfig, Dict[str, Any]],
) -> ScoreResult:
    """Evaluate threat signals against configured thresholds and weights."""
    # Normalize signals
    if isinstance(signals, ThreatSignals):
        sig_dict = signals.model_dump()
    else:
        sig_dict = dict(signals)

    # Normalize config
    if isinstance(cfg, AppConfig):
        weights = cfg.weights.model_dump()
        thresholds = cfg.thresholds.model_dump()
    elif isinstance(cfg, dict):
        weights = cfg.get("weights", {})
        thresholds = cfg.get("thresholds", {})
    else:
        weights = {}
        thresholds = {}

    w_rapid = weights.get("rapid_encryption", 40)
    w_rename = weights.get("mass_rename", 30)
    w_entropy = weights.get("high_entropy", 25)
    w_cpu = weights.get("cpu_spike", 15)
    w_unknown = weights.get("unknown_program", 10)

    t_fpm = thresholds.get("files_per_minute", 20)
    t_rename = thresholds.get("renames", 10)
    t_ext = thresholds.get("extension_changes", 5)
    t_entropy = thresholds.get("entropy_high", 7.5)

    fpm = sig_dict.get("files_per_minute", 0)
    renames = sig_dict.get("renames", 0)
    ext_changes = sig_dict.get("extension_changes", 0)
    avg_entropy = sig_dict.get("avg_entropy", 0.0)
    cpu_spike = sig_dict.get("cpu_spike", False)
    unknown_prog = sig_dict.get("unknown_program", False)

    score = 0
    fired_rules: List[str] = []
    breakdown: Dict[str, int] = {}

    # Rule 1: Rapid File Modification / Encryption Rate
    if fpm >= t_fpm:
        score += w_rapid
        fired_rules.append("rapid_encryption")
        breakdown["rapid_encryption"] = w_rapid

    # Rule 2: Mass Rename or Extension Modification
    if renames >= t_rename or ext_changes >= t_ext:
        score += w_rename
        fired_rules.append("mass_rename")
        breakdown["mass_rename"] = w_rename

    # Rule 3: High Shannon Entropy
    if avg_entropy >= t_entropy:
        score += w_entropy
        fired_rules.append("high_entropy")
        breakdown["high_entropy"] = w_entropy

    # Rule 4: System/Process CPU Spike
    if cpu_spike:
        score += w_cpu
        fired_rules.append("cpu_spike")
        breakdown["cpu_spike"] = w_cpu

    # Rule 5: Unknown / Untrusted Program Activity
    if unknown_prog:
        score += w_unknown
        fired_rules.append("unknown_program")
        breakdown["unknown_program"] = w_unknown

    # Score bounded between 0 and 100
    total_score = float(min(100, max(0, score)))

    # Level classification
    if total_score < 40.0:
        level = "Normal"
    elif total_score < 70.0:
        level = "Warning"
    else:
        level = "Critical"

    return ScoreResult(
        score=total_score,
        level=level,
        fired_rules=fired_rules,
        breakdown=breakdown,
        timestamp=datetime.now(timezone.utc),
    )
