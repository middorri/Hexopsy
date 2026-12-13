"""Load binary samples from files, hex strings, or packet captures."""
from pathlib import Path
from typing import Iterable

from protocol_assistant.core import pcap_reader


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


def load_many(paths: Iterable[str | Path]) -> list[bytes]:
    return [load_from_file(p) for p in paths]


def load_hex_many(hex_strings: Iterable[str]) -> list[bytes]:
    return [load_from_hex(h) for h in hex_strings]


def load_hex_lines(path: str | Path) -> list[bytes]:
    """Read a text file containing one hex string per line."""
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


# --- Capture (pcap / pcapng) routing ---------------------------------
def is_capture(data: bytes) -> bool:
    """True if raw file bytes are a pcap or pcapng capture."""
    return pcap_reader.is_capture(data)


def extract_payloads(data: bytes) -> list[bytes]:
    """Extract application payloads from a pcap/pcapng blob.

    One sample per packet that carries a TCP or UDP payload.
    Packets without an app-layer payload (pure ACKs, ARP, ICMP, etc.)
    are skipped.
    """
    return list(pcap_reader.iter_payloads(data))