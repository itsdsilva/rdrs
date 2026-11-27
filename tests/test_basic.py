import os, math
from app.core.entropy import shannon_entropy, file_entropy
def test_entropy_random():
    data = os.urandom(10000)
    assert shannon_entropy(data) > 7.5
def test_entropy_text():
    data = b"aaaaaa" * 100
    assert shannon_entropy(data) < 1.0

from app.detectors.scoring import score_signals
def test_scoring_critical():
    cfg = {"thresholds":{"files_per_minute":20,"renames":10,"extension_changes":5,"entropy_high":7.5},"weights":{"rapid_encryption":40,"mass_rename":30,"high_entropy":25,"cpu_spike":15,"unknown_program":10}}
    sigs = {"files_per_minute":50,"renames":20,"extension_changes":20,"avg_entropy":7.9}
    score, level, fired = score_signals(sigs, cfg)
    assert level == "Critical"
    assert score >= 70
