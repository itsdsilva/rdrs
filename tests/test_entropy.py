"""Unit tests for Shannon entropy detector."""

import os
import tempfile
from pathlib import Path
from app.core.entropy import file_entropy, is_high_entropy, shannon_entropy


def test_entropy_empty():
    assert shannon_entropy(b"") == 0.0


def test_entropy_single_byte_uniform():
    # Only 1 unique byte has 0 entropy
    data = b"a" * 1000
    assert shannon_entropy(data) == 0.0


def test_entropy_predictable_text():
    # Repetitive natural text has low entropy (< 4.0)
    data = b"Hello world! This is a standard readable document.\n" * 50
    h = shannon_entropy(data)
    assert 1.0 < h < 5.0


def test_entropy_random_bytes():
    # High-entropy random payload (looks encrypted) approaches 8.0
    data = os.urandom(10000)
    h = shannon_entropy(data)
    assert h >= 7.8


def test_file_entropy_sampling():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create small text file
        p_txt = Path(tmpdir) / "normal.txt"
        p_txt.write_text("Standard document " * 200)
        assert file_entropy(p_txt) < 5.0

        # Create simulated encrypted file
        p_enc = Path(tmpdir) / "encrypted.dat"
        p_enc.write_bytes(os.urandom(70000))  # Exceeds 64 KB sample
        assert file_entropy(p_enc) >= 7.8


def test_file_entropy_missing_file():
    assert file_entropy("non_existent_file_path_xyz.bin") == 0.0


def test_is_high_entropy():
    assert is_high_entropy(7.9, threshold=7.5) is True
    assert is_high_entropy(3.2, threshold=7.5) is False
    assert is_high_entropy(os.urandom(5000), threshold=7.5) is True
    assert is_high_entropy(b"normal text document", threshold=7.5) is False
