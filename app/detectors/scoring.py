def score_signals(signals, cfg):
    w = cfg["weights"]
    t = cfg["thresholds"]
    score = 0
    fired = []
    if signals["files_per_minute"] >= t["files_per_minute"]:
        score += w["rapid_encryption"]; fired.append("rapid_encryption")
    if signals["renames"] >= t["renames"]:
        score += w["mass_rename"]; fired.append("mass_rename")
    if signals["avg_entropy"] >= t["entropy_high"]:
        score += w["high_entropy"]; fired.append("high_entropy")
    score = min(100, score)
    level = "Normal" if score < 40 else ("Warning" if score < 70 else "Critical")
    return score, level, fired
