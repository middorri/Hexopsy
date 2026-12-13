"""Compare samples: prefix, suffix, variable regions, pairwise diffs."""
Region = tuple[int, int]  # inclusive start, inclusive end


def _is_variable_column(samples: list[bytes], i: int) -> bool:
    """True if samples disagree at offset i, or if some sample is too short."""
    column = [s[i] for s in samples if i < len(s)]
    return len(set(column)) > 1 or len(column) < len(samples)


def common_prefix(samples: list[bytes]) -> bytes:
    if not samples:
        return b""
    ref = samples[0]
    limit = min(len(s) for s in samples)
    i = 0
    while i < limit and all(s[i] == ref[i] for s in samples):
        i += 1
    return ref[:i]


def common_suffix(samples: list[bytes]) -> bytes:
    if not samples:
        return b""
    ref = samples[0]
    limit = min(len(s) for s in samples)
    i = 0
    while i < limit and all(s[-1 - i] == ref[-1 - i] for s in samples):
        i += 1
    return ref[-i:] if i else b""


def variable_regions(samples: list[bytes]) -> list[Region]:
    """Contiguous ranges of offsets that differ across the samples."""
    if not samples:
        return []
    max_len = max(len(s) for s in samples)
    regions: list[Region] = []
    start: int | None = None
    for i in range(max_len):
        if _is_variable_column(samples, i):
            if start is None:
                start = i
        elif start is not None:
            regions.append((start, i - 1))
            start = None
    if start is not None:
        regions.append((start, max_len - 1))
    return regions


def _differing_ranges(a: bytes, b: bytes) -> list[Region]:
    """Ranges where a and b differ, limited to the overlapping prefix."""
    ranges: list[Region] = []
    start: int | None = None
    limit = min(len(a), len(b))
    for i in range(limit):
        if a[i] != b[i]:
            if start is None:
                start = i
        elif start is not None:
            ranges.append((start, i - 1))
            start = None
    if start is not None:
        ranges.append((start, limit - 1))
    return ranges


def diff_ranges(a: bytes, b: bytes) -> list[Region]:
    """Where two samples differ (useful for controlled A/B analysis)."""
    ranges = _differing_ranges(a, b)
    if len(a) != len(b):
        # Add a range covering the extra bytes on the longer sample.
        limit = min(len(a), len(b))
        ranges.append((limit, max(len(a), len(b)) - 1))
    return ranges