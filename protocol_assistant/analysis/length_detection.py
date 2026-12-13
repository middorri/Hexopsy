"""Search for length fields by testing candidate (offset, width, endian, mode)."""
from dataclasses import dataclass

MIN_SAMPLES = 3
WIDTHS = (1, 2, 4)
ENDIANS = ("big", "little")
MODES = ("total", "remaining")


@dataclass
class LengthCandidate:
    offset: int
    width: int
    endian: str
    mode: str
    hits: int
    total: int

    @property
    def confidence(self) -> float:
        return self.hits / self.total if self.total else 0.0

    def as_dict(self) -> dict:
        return {
            "offset": self.offset,
            "width": self.width,
            "endian": self.endian,
            "mode": self.mode,
            "confidence": round(self.confidence, 3),
            "hits": self.hits,
            "total": self.total,
        }


def detect_length_fields(samples: list[bytes]) -> list[LengthCandidate]:
    """Return every length-field hypothesis that explains *all* samples.

    Modes:
      - total:     field value == len(sample)
      - remaining: field value == len(sample) - offset - width
    """
    if len(samples) < MIN_SAMPLES:
        return []

    max_len = max(len(s) for s in samples)
    candidates: list[LengthCandidate] = []

    for offset in range(max_len):
        for width in WIDTHS:
            for endian in ENDIANS:
                for mode in MODES:
                    hits = 0
                    total = 0
                    for s in samples:
                        if offset + width > len(s):
                            continue
                        total += 1
                        value = int.from_bytes(s[offset:offset + width], endian)
                        target = (
                            len(s)
                            if mode == "total"
                            else len(s) - offset - width
                        )
                        if value == target:
                            hits += 1
                    if total >= MIN_SAMPLES and hits == total:
                        candidates.append(
                            LengthCandidate(offset, width, endian, mode, hits, total)
                        )

    # stable sort: prefer wider fields first (more specific), then earlier offsets
    candidates.sort(key=lambda c: (-c.width, c.offset))
    return candidates
