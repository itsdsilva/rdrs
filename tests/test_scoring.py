"""Unit tests for rule-based threat scoring engine."""

from app.core.config import AppConfig
from app.detectors.scoring import evaluate_signals, score_signals


def test_scoring_normal_baseline():
    cfg = AppConfig()
    signals = {
        "files_per_minute": 5,
        "renames": 1,
        "extension_changes": 0,
        "avg_entropy": 3.8,
        "cpu_spike": False,
        "unknown_program": False,
    }
    score, level, fired = score_signals(signals, cfg)
    assert score == 0.0
    assert level == "Normal"
    assert fired == []


def test_scoring_single_rule_rapid_encryption():
    cfg = AppConfig()
    signals = {
        "files_per_minute": 30,  # >= 20 threshold
        "renames": 2,
        "extension_changes": 0,
        "avg_entropy": 4.0,
        "cpu_spike": False,
        "unknown_program": False,
    }
    res = evaluate_signals(signals, cfg)
    assert res.score == 40.0
    assert res.level == "Warning"
    assert res.fired_rules == ["rapid_encryption"]


def test_scoring_mass_rename_rule():
    cfg = AppConfig()
    signals = {
        "files_per_minute": 5,
        "renames": 15,  # >= 10 threshold
        "extension_changes": 12,
        "avg_entropy": 4.0,
    }
    res = evaluate_signals(signals, cfg)
    assert res.score == 30.0
    assert res.level == "Normal"
    assert "mass_rename" in res.fired_rules


def test_scoring_critical_combination():
    cfg = AppConfig()
    # Rapid encryption (40) + mass rename (30) + high entropy (25) = 95
    signals = {
        "files_per_minute": 45,
        "renames": 20,
        "extension_changes": 18,
        "avg_entropy": 7.95,
        "cpu_spike": False,
        "unknown_program": False,
    }
    score, level, fired = score_signals(signals, cfg)
    assert score == 95.0
    assert level == "Critical"
    assert set(fired) == {"rapid_encryption", "mass_rename", "high_entropy"}


def test_scoring_cap_at_100():
    cfg = AppConfig()
    # All 5 rules fired: 40 + 30 + 25 + 15 + 10 = 120 -> capped at 100
    signals = {
        "files_per_minute": 50,
        "renames": 25,
        "extension_changes": 20,
        "avg_entropy": 7.9,
        "cpu_spike": True,
        "unknown_program": True,
    }
    res = evaluate_signals(signals, cfg)
    assert res.score == 100.0
    assert res.level == "Critical"
    assert len(res.fired_rules) == 5


def test_scoring_level_boundaries():
    cfg = AppConfig()
    # Test Normal boundary (< 40)
    res_normal = evaluate_signals({"files_per_minute": 0, "renames": 12, "avg_entropy": 2.0}, cfg)  # 30
    assert res_normal.score == 30.0
    assert res_normal.level == "Normal"

    # Test Warning boundary (40 to 69)
    res_warn = evaluate_signals({"files_per_minute": 25, "renames": 0, "avg_entropy": 2.0}, cfg)  # 40
    assert res_warn.score == 40.0
    assert res_warn.level == "Warning"

    # Test Critical boundary (>= 70)
    res_crit = evaluate_signals({"files_per_minute": 25, "renames": 15, "avg_entropy": 2.0}, cfg)  # 40 + 30 = 70
    assert res_crit.score == 70.0
    assert res_crit.level == "Critical"
