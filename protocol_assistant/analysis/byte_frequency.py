"""Byte frequency statistics for a single sample."""
from collections import Counter


def byte_frequency(data: bytes) -> dict[int, int]:
    """How many times each byte value appears."""
    return dict(Counter(data))


def most_common_bytes(data: bytes, n: int = 8) -> list[tuple[int, int]]:
    """The n most frequent byte values, as (byte_value, count) pairs."""
    return Counter(data).most_common(n)
