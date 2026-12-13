"""Shannon entropy, per-message and per-offset."""
import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def column_entropy(samples: list[bytes]) -> list[float]:
    """Entropy of each byte position across all samples.

    Low values (~0) mean "constant column". High values mean "varies".
    Useful for locating headers, payloads, and random-looking fields.
    """
    max_len = max((len(s) for s in samples), default=0)
    profile: list[float] = []
    for i in range(max_len):
        column = bytes(s[i] for s in samples if i < len(s))
        profile.append(shannon_entropy(column))
    return profile


def average_entropy(samples: list[bytes]) -> float:
    if not samples:
        return 0.0
    return sum(shannon_entropy(s) for s in samples) / len(samples)
