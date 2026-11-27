"""Shannon entropy calculation module for ransomware detection.

High entropy (approaching 8.0 bits/byte) strongly correlates with encrypted
or compressed data payloads, a core fingerprint of ransomware activity.
"""

import collections
import math
import os
from pathlib import Path
from typing import Optional, Union

# Re-export load_config for backward compatibility
from app.core.config import load_config


def shannon_entropy(data: bytes) -> float:
    """Calculate the Shannon entropy of a byte sequence.

    Formula:
        H(X) = -sum(p(x) * log2(p(x))) for each unique byte x in data

    Returns:
        float between 0.0 (completely uniform/predictable) and 8.0 (completely random/encrypted).
    """
    if not data:
        return 0.0

    length = len(data)
    counts = collections.Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def file_entropy(path: Union[str, Path], sample_size: int = 65536) -> float:
    """Calculate Shannon entropy of a file, sampling the first N bytes (default 64 KB).

    Sampling the initial 64 KB ensures sub-millisecond evaluation even on multi-gigabyte files
    while accurately capturing ransomware encryption headers/bodies.

    Returns 0.0 if file does not exist, is empty, or cannot be accessed.
    """
    try:
        p = Path(path)
        if not p.is_file():
            return 0.0

        with open(p, "rb") as f:
            sample = f.read(sample_size)
            return shannon_entropy(sample)
    except (FileNotFoundError, PermissionError, OSError):
        return 0.0


def is_high_entropy(val: Union[float, bytes, str, Path], threshold: float = 7.5) -> bool:
    """Determine whether a given file, bytes, or entropy score exceeds the high-entropy threshold."""
    if isinstance(val, (int, float)):
        return val >= threshold
    elif isinstance(val, bytes):
        return shannon_entropy(val) >= threshold
    elif isinstance(val, (str, Path)):
        return file_entropy(val) >= threshold
    return False
