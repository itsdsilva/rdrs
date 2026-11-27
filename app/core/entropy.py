import math, os
from pathlib import Path
from collections import Counter
import yaml

def load_config(path="config.yaml"):
    with open(path) as f:
        return yaml.safe_load(f)

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for c in counts.values():
        p = c / total
        entropy -= p * math.log2(p)
    return entropy

def file_entropy(path, sample=65536):
    try:
        with open(path, "rb") as f:
            data = f.read(sample)
        return shannon_entropy(data)
    except Exception:
        return 0.0
