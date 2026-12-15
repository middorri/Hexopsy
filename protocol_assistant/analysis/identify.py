
"""
Protocol Identification Engine
------------------------------
Identifies common network protocols from raw protocol payloads.

Input: bytes
Output: protocol, confidence, evidence, metadata

Note:
- Expects protocol payloads, not complete Ethernet frames.
- TCP stream reassembly is not implemented here.
- Confidence is a heuristic, not a calibrated probability.
"""

from dataclasses import dataclass, field
from typing import Optional


UNKNOWN = "Unknown"


@dataclass
class Detection:
    protocol: str
    confidence: float
    evidence: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    complete: bool = True

    def to_dict(self):
        return {
            "protocol": self.protocol,
            "confidence": round(self.confidence, 2),
            "evidence": self.evidence,
            "metadata": self.metadata,
            "complete": self.complete,
        }


# --------------------------------------------------
# HTTP
# --------------------------------------------------

HTTP_METHODS = (
    b"GET", b"POST", b"PUT", b"DELETE",
    b"HEAD", b"OPTIONS", b"PATCH",
    b"CONNECT", b"TRACE",
)


def detect_http(data: bytes) -> Optional[Detection]:
    if not data:
        return None

    line = data.split(b"\r\n", 1)[0]

    # HTTP response
    if line.startswith(b"HTTP/"):
        parts = line.split(b" ")

        if len(parts) >= 2:
            try:
                version = parts[0].decode("ascii")
                status = int(parts[1])

                if version in ("HTTP/1.0", "HTTP/1.1") and 100 <= status <= 599:
                    return Detection(
                        "HTTP",
                        0.99,
                        ["Valid HTTP response status line"],
                        {"version": version, "status": status}
                    )
            except (ValueError, UnicodeDecodeError):
                pass

    # HTTP request
    parts = line.split(b" ")

    if len(parts) == 3:
        method, target, version = parts

        if (
            method in HTTP_METHODS
            and target
            and version in (b"HTTP/1.0", b"HTTP/1.1")
        ):
            return Detection(
                "HTTP",
                0.99,
                ["Valid HTTP request line"],
                {
                    "method": method.decode("ascii"),
                    "target": target.decode("ascii", errors="replace"),
                    "version": version.decode("ascii")
                }
            )

    return None


# --------------------------------------------------
# TLS
# --------------------------------------------------

TLS_CONTENT_TYPES = {
    20: "ChangeCipherSpec",
    21: "Alert",
    22: "Handshake",
    23: "ApplicationData",
}

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2 / legacy TLS 1.3",
    0x0304: "TLS 1.3",
}


def parse_tls_extensions(data: bytes) -> dict:
    """Extract selected extensions from a TLS extension block."""

    result = {}
    pos = 0

    while pos + 4 <= len(data):
        ext_type = int.from_bytes(data[pos:pos + 2], "big")
        ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4

        if pos + ext_len > len(data):
            break

        value = data[pos:pos + ext_len]
        pos += ext_len

        # Supported Versions (RFC 8446)
        if ext_type == 43:
            if len(value) >= 3:
                versions_len = value[0]

                if versions_len % 2 == 0 and versions_len + 1 <= len(value):
                    versions = [
                        int.from_bytes(value[i:i + 2], "big")
                        for i in range(1, 1 + versions_len, 2)
                    ]

                    result["supported_versions"] = [
                        TLS_VERSIONS.get(v, hex(v))
                        for v in versions
                    ]

        # Server Name Indication
        elif ext_type == 0:
            if len(value) >= 5:
                name_type = value[2]
                name_len = int.from_bytes(value[3:5], "big")

                if name_type == 0 and 5 + name_len <= len(value):
                    result["server_name"] = (
                        value[5:5 + name_len]
                        .decode("ascii", errors="replace")
                    )

        # ALPN
        elif ext_type == 16:
            if len(value) >= 3:
                list_len = int.from_bytes(value[:2], "big")
                protocols = []
                p = 2

                while p < min(2 + list_len, len(value)):
                    size = value[p]
                    p += 1

                    if p + size > len(value):
                        break

                    protocols.append(
                        value[p:p + size].decode(
                            "ascii", errors="replace"
                        )
                    )
                    p += size

                result["alpn"] = protocols

    return result


def parse_client_hello(body: bytes) -> Optional[dict]:
    """Parse TLS ClientHello structure."""

    if len(body) < 35:
        return None

    pos = 0

    legacy_version = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2

    pos += 32  # Random

    session_len = body[pos]
    pos += 1

    if pos + session_len + 2 > len(body):
        return None

    pos += session_len

    cipher_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2

    # NOTE: cipher_len == 0 is legal (RFC 5246 §7.4.1.2 — the cipher_suites
    # vector is length-prefixed but not required to be non-empty; TLS 1.3
    # psk_ke / early-data-only ClientHellos can in principle omit suites).
    # Only reject odd lengths and overflows.
    if cipher_len % 2 or pos + cipher_len + 1 > len(body):
        return None

    ciphers = [
        hex(int.from_bytes(body[i:i + 2], "big"))
        for i in range(pos, pos + cipher_len, 2)
    ]

    pos += cipher_len

    compression_len = body[pos]
    pos += 1

    if compression_len == 0 or pos + compression_len > len(body):
        return None

    pos += compression_len

    extensions = {}

    if pos < len(body):
        if pos + 2 > len(body):
            return None

        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2

        if pos + ext_len > len(body):
            return None

        extensions = parse_tls_extensions(body[pos:pos + ext_len])

    return {
        "legacy_version": TLS_VERSIONS.get(
            legacy_version, hex(legacy_version)
        ),
        "cipher_suites": ciphers,
        "extensions": extensions,
    }


def detect_tls(data: bytes) -> Optional[Detection]:
    if len(data) < 5:
        return None

    content_type = data[0]
    version = int.from_bytes(data[1:3], "big")
    record_len = int.from_bytes(data[3:5], "big")

    if content_type not in TLS_CONTENT_TYPES:
        return None

    if version not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
        return None

    if record_len > 18432:
        return None

    content_name = TLS_CONTENT_TYPES[content_type]
    evidence = ["Recognized TLS record header"]

    metadata = {
        "record_type": content_name,
        "record_version": TLS_VERSIONS[version],
        "record_length": record_len,
    }

    if len(data) < 5 + record_len:
        return Detection(
            "TLS",
            0.70,
            evidence + ["TLS record is incomplete or truncated"],
            metadata,
            complete=False
        )

    if content_type == 22 and record_len >= 4:
        handshake = data[5:5 + record_len]

        handshake_type = handshake[0]
        handshake_len = int.from_bytes(handshake[1:4], "big")

        handshake_names = {
            1: "ClientHello",
            2: "ServerHello",
            4: "NewSessionTicket",
            8: "EncryptedExtensions",
            11: "Certificate",
            15: "CertificateVerify",
            20: "Finished",
        }

        metadata["handshake_type"] = handshake_names.get(
            handshake_type, f"Unknown ({handshake_type})"
        )

        if handshake_len + 4 > len(handshake):
            return Detection(
                "TLS",
                0.85,
                evidence + ["Handshake header recognized; body incomplete"],
                metadata,
                complete=False
            )

        evidence.append("Valid TLS handshake framing")

        body = handshake[4:4 + handshake_len]

        if handshake_type == 1:
            hello = parse_client_hello(body)

            if hello is not None:
                metadata.update(hello)
                evidence.append("ClientHello structure validated")

                if "supported_versions" in hello["extensions"]:
                    metadata["negotiated_version"] = (
                        hello["extensions"]["supported_versions"]
                    )

                if "server_name" in hello["extensions"]:
                    evidence.append("SNI extension identified")

                if "alpn" in hello["extensions"]:
                    evidence.append("ALPN extension identified")

        confidence = 0.99 if "ClientHello structure validated" in evidence else 0.95

        return Detection(
            "TLS",
            confidence,
            evidence,
            metadata
        )

    evidence.append("Recognized TLS record content type")

    return Detection(
        "TLS",
        0.90,
        evidence,
        metadata
    )


# --------------------------------------------------
# SSH
# --------------------------------------------------

def detect_ssh(data: bytes) -> Optional[Detection]:
    if not data.startswith(b"SSH-"):
        return None

    line = data.split(b"\r\n", 1)[0]

    try:
        banner = line.decode("ascii")

        if len(banner) > 255:
            return None

        parts = banner.split("-", 2)

        if len(parts) != 3 or parts[1] not in ("1.99", "2.0"):
            return None

        return Detection(
            "SSH",
            0.99,
            ["Recognized SSH identification banner"],
            {"banner": banner}
        )

    except UnicodeDecodeError:
        return None


# --------------------------------------------------
# DNS
# --------------------------------------------------

def detect_dns(data: bytes) -> Optional[Detection]:
    if len(data) < 12:
        return None

    transaction_id = int.from_bytes(data[0:2], "big")
    flags = int.from_bytes(data[2:4], "big")

    qdcount = int.from_bytes(data[4:6], "big")
    ancount = int.from_bytes(data[6:8], "big")
    nscount = int.from_bytes(data[8:10], "big")
    arcount = int.from_bytes(data[10:12], "big")

    is_response = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x0F

    if opcode > 5:
        return None

    if qdcount + ancount + nscount + arcount > 4096:
        return None

    # DNS query names
    pos = 12

    if qdcount > 0:
        labels = []
        total_length = 0

        while pos < len(data):
            size = data[pos]
            pos += 1

            if size == 0:
                break

            # Compressed DNS name
            if size & 0xC0:
                if size & 0xC0 != 0xC0 or pos >= len(data):
                    return None

                pos += 1
                break

            if size > 63 or pos + size > len(data):
                return None

            total_length += size + 1

            if total_length > 255:
                return None

            labels.append(
                data[pos:pos + size].decode(
                    "ascii", errors="replace"
                )
            )

            pos += size

        else:
            return None

        if pos + 4 > len(data):
            return None

        qtype = int.from_bytes(data[pos:pos + 2], "big")
        qclass = int.from_bytes(data[pos + 2:pos + 4], "big")

        if qtype == 0 or qclass == 0:
            return None

        metadata = {
            "transaction_id": hex(transaction_id),
            "type": "Response" if is_response else "Query",
            "opcode": opcode,
            "rcode": rcode,
            "query_name": ".".join(labels) if labels else ".",
            "query_type": qtype,
            "query_class": qclass,
        }

    else:
        metadata = {
            "transaction_id": hex(transaction_id),
            "type": "Response" if is_response else "Query",
            "opcode": opcode,
            "rcode": rcode,
        }

    return Detection(
        "DNS",
        0.95,
        ["DNS header and question structure validated"],
        metadata
    )


# --------------------------------------------------
# ICMP Echo
# --------------------------------------------------

def detect_icmp(data: bytes) -> Optional[Detection]:
    if len(data) < 8:
        return None

    icmp_type = data[0]
    code = data[1]

    if icmp_type not in (0, 8) or code != 0:
        return None

    total = 0

    for i in range(0, len(data) - 1, 2):
        total += (data[i] << 8) | data[i + 1]

    if len(data) % 2:
        total += data[-1] << 8

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    if total != 0xFFFF:
        return None

    return Detection(
        "ICMP Echo",
        0.99,
        ["Valid ICMP echo checksum"],
        {
            "type": "Request" if icmp_type == 8 else "Reply",
            "identifier": int.from_bytes(data[4:6], "big"),
            "sequence": int.from_bytes(data[6:8], "big"),
        }
    )


# --------------------------------------------------
# CLASSIFICATION ENGINE
# --------------------------------------------------

DETECTORS = [
    detect_http,
    detect_tls,
    detect_ssh,
    detect_dns,
    detect_icmp,
]


def classify_detailed(data: bytes) -> dict:
    """Return the best protocol identification result.

    Every detector is run. The highest-confidence match wins; ties are
    resolved by detector order (HTTP first, then TLS, SSH, DNS, ICMP).
    Any additional matches are recorded in ``metadata["_alternatives"]``
    so a caller can see what else fired and why the runner-up lost.
    """

    if not isinstance(data, bytes):
        raise TypeError("Expected bytes")

    detections: list[Detection] = [
        d for d in (detector(data) for detector in DETECTORS)
        if d is not None
    ]

    if not detections:
        return Detection(
            UNKNOWN,
            0.0,
            ["No recognized protocol signature or structure"]
        ).to_dict()

    # `list.sort` is stable, so equal-confidence ties keep DETECTORS order.
    detections.sort(key=lambda d: d.confidence, reverse=True)
    best = detections[0]

    if len(detections) > 1:
        best.metadata["_alternatives"] = [
            {
                "protocol": d.protocol,
                "confidence": round(d.confidence, 2),
            }
            for d in detections[1:]
        ]

    return best.to_dict()


# --------------------------------------------------
# COMPATIBILITY API
# --------------------------------------------------

def classify(data: bytes) -> str:
    """Return only the protocol name."""

    return classify_detailed(data)["protocol"]


def identify(samples: list[bytes]) -> list[tuple[str, int]]:
    """Count identified protocols across samples."""
    
    counts: dict[str, int] = {}
    for sample in samples:
        protocol = classify(sample)
        counts[protocol] = counts.get(protocol, 0) + 1
    return sorted(counts.items(), key=lambda item: item[1], reverse=True)


def group_by_protocol(samples: list[bytes]) -> dict[str, list[tuple[int, bytes]]]:
    """Group samples while preserving original indexes.

    Mirrors `identify`: samples that don't match any known protocol are
    excluded. Therefore the total number of samples across all groups
    is ``<= len(samples)``; the difference is the count of unknowns.
    """

    groups: dict[str, list[tuple[int, bytes]]] = {}

    for index, sample in enumerate(samples):
        protocol = classify(sample)

        if protocol == UNKNOWN:
            continue

        groups.setdefault(protocol, []).append((index, sample))

    return groups


def best_match(samples: list[bytes]) -> Optional[str]:
    results = identify(samples)

    return results[0][0] if results else None


# --------------------------------------------------
# EXAMPLE
# --------------------------------------------------

if __name__ == "__main__":
    samples = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"SSH-2.0-OpenSSH_9.2\r\n",
        b"\x17\x03\x03\x00\x05HELLO",
    ]

    for sample in samples:
        result = classify_detailed(sample)

        print("\nProtocol:", result["protocol"])
        print("Confidence:", result["confidence"])
        print("Evidence:", result["evidence"])
        print("Metadata:", result["metadata"])
