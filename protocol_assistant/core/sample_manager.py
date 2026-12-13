"""Group and filter samples."""
from dataclasses import dataclass, field


@dataclass
class SampleSet:
    name: str
    samples: list[bytes] = field(default_factory=list)

    def __post_init__(self) -> None:
        if len(self.samples) < 2:
            raise ValueError("need at least two samples to compare")

    @property
    def size(self) -> int:
        return len(self.samples)

    @property
    def min_len(self) -> int:
        return min(len(s) for s in self.samples)

    @property
    def max_len(self) -> int:
        return max(len(s) for s in self.samples)

    def filter_by_length(self, n: int) -> "SampleSet":
        """Keep only samples of exactly length n.

        NOTE: raises ValueError if fewer than two samples remain,
        because a SampleSet requires at least two to be meaningful.
        """
        return SampleSet(self.name, [s for s in self.samples if len(s) == n])