"""Load binary samples from files or hex strings."""
from pathlib import Path
from typing import Iterable


def load_from_file(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def load_from_hex(s: str) -> bytes:
    cleaned = (
        s.strip()
        .replace(" ", "")
        .replace("\n", "")
        .replace("\t", "")
        .replace("0x", "")
        .replace(":", "")
    )
    if len(cleaned) % 2:
        raise ValueError(f"odd-length hex string: {s!r}")
    return bytes.fromhex(cleaned)

def load_hex_lines(path: str | Path) -> list[bytes]:
    """Read a text file containing one hex string per line; return samples.

    Blank lines are skipped. Raises ValueError with the offending line
    number if any line is not valid hex.
    """
    text = Path(path).read_text()
    samples: list[bytes] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            samples.append(load_from_hex(stripped))
        except ValueError as e:
            raise ValueError(f"{path}:{lineno}: {e}") from None
    return samples

def load_many(paths: Iterable[str | Path]) -> list[bytes]:
    return [load_from_file(p) for p in paths]


def load_hex_many(hex_strings: Iterable[str]) -> list[bytes]:
    return [load_from_hex(h) for h in hex_strings]
