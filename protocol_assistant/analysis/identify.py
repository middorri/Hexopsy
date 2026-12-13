"""Identify well-known protocols from raw sample content.

The registry is intentionally trivial to extend: add a (name, matcher)
tuple to KNOWN_PROTOCOLS and you're done. Matchers take one sample
and return True/False.

Registry order = priority. When a sample matches more than one matcher
(e.g. a TLS ClientHello also matches the generic "TLS" record check),
the first match in the list wins. Put specific matchers before generic.
"""
from typing import Callable

Matcher = Callable[[bytes], bool]
Probe = tuple[str, Matcher]

UNKNOWN = "Unknown"


# ---- Matchers ---------------------------------------------------------
HTTP_METHODS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
    b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ",
)


def _is_http(sample: bytes) -> bool:
    """HTTP request (method + space) or response (HTTP/x.y status)."""
    return sample.startswith(HTTP_METHODS) or sample.startswith(b"HTTP/")


def _is_tls_client_hello(sample: bytes) -> bool:
    """TLS record carrying a ClientHello handshake.

    Layout: content_type=0x16, major=0x03, minor<=0x04,
    record_len(2), handshake_type=0x01, handshake_len(3).
    """
    return (
        len(sample) >= 9
        and sample[0] == 0x16
        and sample[1] == 0x03
        and sample[2] <= 0x04
        and sample[5] == 0x01
    )


def _is_tls_server_hello(sample: bytes) -> bool:
    """Same record shape as ClientHello, handshake type 0x02."""
    return (
        len(sample) >= 9
        and sample[0] == 0x16
        and sample[1] == 0x03
        and sample[2] <= 0x04
        and sample[5] == 0x02
    )


def _is_tls(sample: bytes) -> bool:
    """Generic TLS record: content_type in {20..23}, major version 3."""
    return (
        len(sample) >= 5
        and sample[0] in (0x14, 0x15, 0x16, 0x17)
        and sample[1] == 0x03
    )


def _is_ssh(sample: bytes) -> bool:
    """SSH version banner: 'SSH-<protoversion>-<software>...'."""
    return sample.startswith(b"SSH-")


def _is_dns(sample: bytes) -> bool:
    """DNS message (RFC 1035): 12-byte header + exactly one question."""
    if len(sample) < 12:
        return False
    if int.from_bytes(sample[4:6], "big") != 1:      # QDCOUNT
        return False
    pos = 12
    name_len = 0
    while pos < len(sample):
        label_len = sample[pos]
        if label_len == 0x00:
            pos += 1
            break
        if label_len > 63:
            return False
        pos += 1 + label_len
        name_len += 1 + label_len
        if name_len > 255:
            return False
    else:
        return False
    return pos + 4 <= len(sample)                     # QTYPE + QCLASS


def _is_icmp_echo(sample: bytes) -> bool:
    """ICMP echo request (type 8) or reply (type 0), code 0.

    Validates the one's-complement checksum, which folds to 0xFFFF
    when computed over the whole message. This rejects most random
    bytes that happen to start with 0x08 0x00.
    """
    if len(sample) < 8:
        return False
    if sample[0] not in (0x00, 0x08) or sample[1] != 0x00:
        return False
    total = 0
    for i in range(0, len(sample) - 1, 2):
        total += (sample[i] << 8) | sample[i + 1]
    if len(sample) % 2:
        total += sample[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


# ---- Registry ---------------------------------------------------------
# Order matters — specific before generic.
KNOWN_PROTOCOLS: list[Probe] = [
    ("HTTP",            _is_http),
    ("TLS ClientHello", _is_tls_client_hello),
    ("TLS ServerHello", _is_tls_server_hello),
    ("TLS",             _is_tls),
    ("SSH",             _is_ssh),
    ("DNS",             _is_dns),
    ("ICMP Echo",       _is_icmp_echo),
]


# ---- Public API -------------------------------------------------------
def identify(samples: list[bytes]) -> list[tuple[str, int]]:
    """Return (name, hits) for every matcher matched by >=1 sample."""
    results: list[tuple[str, int]] = []
    for name, matcher in KNOWN_PROTOCOLS:
        hits = sum(1 for s in samples if matcher(s))
        if hits:
            results.append((name, hits))
    results.sort(key=lambda r: -r[1])
    return results


def classify(sample: bytes) -> str:
    """Best-matching protocol name for one sample, or 'Unknown'."""
    for name, matcher in KNOWN_PROTOCOLS:
        if matcher(sample):
            return name
    return UNKNOWN


def group_by_protocol(
    samples: list[bytes],
) -> dict[str, list[tuple[int, bytes]]]:
    """Bucket samples by classify() result, preserving original order.

    Returns {protocol: [(original_index, sample), ...]}.
    """
    groups: dict[str, list[tuple[int, bytes]]] = {}
    for i, s in enumerate(samples):
        groups.setdefault(classify(s), []).append((i, s))
    return groups


def best_match(samples: list[bytes]) -> str | None:
    """Single top-scoring protocol name, or None if no matcher fired."""
    results = identify(samples)
    return results[0][0] if results else None