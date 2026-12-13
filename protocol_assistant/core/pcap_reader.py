"""Extract application payloads from pcap / pcapng byte blobs.

Pure standard library. Handles:
  - classic pcap, both endiannesses, microsecond and nanosecond timestamps
  - pcapng (multiple sections, multiple interfaces per section)
  - Ethernet (with 802.1Q / QinQ VLAN tags), raw IP, Linux SLL / SLL2

For each packet, strips L2/L3/L4 and returns the application payload.
Packets that don't parse as IPv4/IPv6 + TCP/UDP are skipped. Fragmented
IPv4 and any IPv6 extension header beyond the standard set are skipped.

No TCP reassembly — one sample == one packet's payload. For protocols
where a single message spans multiple segments, use tshark instead.
"""
import struct

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",   # little endian, us
    b"\xa1\xb2\xc3\xd4": ">",   # big endian, us
    b"\x4d\x3c\xb2\xa1": "<",   # little endian, ns
    b"\xa1\xb2\x3c\x4d": ">",   # big endian, ns
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def is_capture(data: bytes) -> bool:
    """True if the blob starts with a pcap or pcapng magic."""
    return len(data) >= 4 and (data[:4] in PCAP_MAGICS
                               or data[:4] == PCAPNG_MAGIC)


def iter_payloads(data: bytes):
    """Yield application payloads from a pcap/pcapng blob."""
    if data[:4] == PCAPNG_MAGIC:
        packet_iter = _iter_pcapng(data)
    elif data[:4] in PCAP_MAGICS:
        packet_iter = _iter_pcap(data)
    else:
        return
    for link_type, frame in packet_iter:
        payload = _ip_payload(link_type, frame)
        if payload:
            yield payload


# --- Classic pcap -----------------------------------------------------
def _iter_pcap(data: bytes):
    endian = PCAP_MAGICS[data[:4]]
    if len(data) < 24:
        return
    network = struct.unpack_from(f"{endian}I", data, 20)[0]
    pos = 24
    while pos + 16 <= len(data):
        incl_len = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
        pos += 16
        if incl_len == 0 or pos + incl_len > len(data):
            break
        yield network, data[pos:pos + incl_len]
        pos += incl_len


# --- pcapng -----------------------------------------------------------
def _iter_pcapng(data: bytes):
    pos = 0
    endian = "<"
    interfaces: list[int] = []
    while pos + 12 <= len(data):
        block_type = struct.unpack_from(f"{endian}I", data, pos)[0]
        if block_type == 0x0A0D0D0A:
            bom = data[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            interfaces = []
        block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
        if block_len < 12 or pos + block_len > len(data):
            break
        if block_type == 0x00000001 and block_len >= 20:
            link_type = struct.unpack_from(f"{endian}H", data, pos + 8)[0]
            interfaces.append(link_type)
        elif block_type == 0x00000006 and block_len >= 32:
            iface_id = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            caplen = struct.unpack_from(f"{endian}I", data, pos + 20)[0]
            payload = data[pos + 28:pos + 28 + caplen]
            if iface_id < len(interfaces):
                yield interfaces[iface_id], payload
        elif block_type == 0x00000003 and block_len >= 16:
            caplen = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            payload = data[pos + 12:pos + 12 + caplen]
            if interfaces:
                yield interfaces[0], payload
        pos += block_len


# --- L2 -> L3 -> L4 -> application payload ----------------------------
def _ip_payload(link_type: int, frame: bytes) -> bytes | None:
    if link_type == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = int.from_bytes(frame[12:14], "big")
        offset = 14
        for _ in range(2):  # 802.1Q / QinQ
            if ethertype == 0x8100 and len(frame) >= offset + 4:
                ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
                offset += 4
            else:
                break
        ip = frame[offset:]
        if ethertype == 0x0800:
            return _ipv4_payload(ip)
        if ethertype == 0x86DD:
            return _ipv6_payload(ip)
        return None
    if link_type == 101:  # Raw IP
        if not frame:
            return None
        v = frame[0] >> 4
        if v == 4:
            return _ipv4_payload(frame)
        if v == 6:
            return _ipv6_payload(frame)
        return None
    if link_type == 113:  # Linux SLL
        if len(frame) < 16:
            return None
        ethertype = int.from_bytes(frame[14:16], "big")
        ip = frame[16:]
        if ethertype == 0x0800:
            return _ipv4_payload(ip)
        if ethertype == 0x86DD:
            return _ipv6_payload(ip)
        return None
    if link_type == 276:  # Linux SLL2
        if len(frame) < 20:
            return None
        ethertype = int.from_bytes(frame[0:2], "big")
        ip = frame[20:]
        if ethertype == 0x0800:
            return _ipv4_payload(ip)
        if ethertype == 0x86DD:
            return _ipv6_payload(ip)
        return None
    return None


def _ipv4_payload(ip: bytes) -> bytes | None:
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl:
        return None
    flags_frag = int.from_bytes(ip[6:8], "big")
    if flags_frag & 0x3FFF:  # MF or fragment offset — no reassembly
        return None
    total_len = int.from_bytes(ip[2:4], "big")
    protocol = ip[9]
    end = min(total_len, len(ip))
    return _l4_payload(protocol, ip[ihl:end])


def _ipv6_payload(ip: bytes) -> bytes | None:
    if len(ip) < 40 or (ip[0] >> 4) != 6:
        return None
    next_header = ip[6]
    payload_len = int.from_bytes(ip[4:6], "big")
    offset = 40
    for _ in range(8):
        if next_header in (6, 17):
            break
        if next_header in (0, 43, 44, 60):
            if offset + 8 > len(ip):
                return None
            if next_header == 44:  # fragment header
                hdr_len = 8
            else:
                hdr_len = (ip[offset + 1] + 1) * 8
            if hdr_len < 8:
                return None
            next_header = ip[offset]
            offset += hdr_len
        else:
            return None  # AH, ESP, etc. — unsupported
    end = min(offset + payload_len, len(ip))
    return _l4_payload(next_header, ip[offset:end])


def _l4_payload(protocol: int, l4: bytes) -> bytes | None:
    if protocol == 6:  # TCP
        if len(l4) < 20:
            return None
        data_offset = (l4[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(l4):
            return None
        return l4[data_offset:] or None
    if protocol == 17:  # UDP
        if len(l4) < 8:
            return None
        return l4[8:] or None
    return None