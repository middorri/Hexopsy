"""Human-readable console output.

Each section of the report is its own function so you can read them
top-to-bottom and add/remove sections without touching the others.
"""
import statistics

from protocol_assistant.analysis import differential, entropy, identify, length_detection


def _hex(b: bytes) -> str:
    return b.hex(" ").upper() if b else "(none)"


def _print_header(samples: list[bytes], name: str) -> None:
    print(f"[+] Protocol: {name}")
    print(f"[+] Samples loaded: {len(samples)}")
    print(f"[+] Sizes: {sorted({len(s) for s in samples})}")
    if len(samples) > 1 and len(set(samples)) == 1:
        print(f"[!] Warning: all {len(samples)} samples are byte-identical. "
              "Load distinct messages for meaningful analysis.")


def _print_detection(samples: list[bytes]) -> None:
    matches = [(p, n) for p, n in identify.identify(samples) if p != identify.UNKNOWN]
    if not matches:
        print("[+] Detected protocol: (unrecognized — structural analysis only)")
        return
    top_name, top_hits = matches[0]
    print(f"[+] Detected protocol: {top_name} ({top_hits}/{len(samples)} samples matched)")
    for n, h in matches[1:]:
        print(f"    also matched: {n} ({h}/{len(samples)})")


def _print_structure(samples: list[bytes]) -> None:
    regions = differential.variable_regions(samples)
    if regions:
        print(f"[+] Variable regions: {['%d-%d' % r for r in regions]}")
    else:
        print("[+] Variable regions: (none — samples are identical?)")

    candidates = length_detection.detect_length_fields(samples)
    if not candidates:
        print("[+] No length field candidates")
        return
    for c in candidates[:3]:
        end = c.offset + c.width - 1
        print(
            f"[+] Candidate length field: offsets {c.offset}-{end} "
            f"({c.endian} uint{c.width * 8}, mode={c.mode}, "
            f"confidence {c.confidence:.2f})"
        )


def _print_entropy(samples: list[bytes]) -> None:
    avg = statistics.mean(entropy.shannon_entropy(s) for s in samples)
    print(f"[+] Entropy (avg/message): {avg:.2f} bits/byte")

    print("[+] Per-offset entropy:")
    for i, e in enumerate(entropy.column_entropy(samples)):
        bar = "#" * int(e * 8)
        print(f"    offset {i:>2}: {e:4.2f} {bar}")


def print_analysis(samples: list[bytes], name: str = "Unknown") -> None:
    _print_header(samples, name)
    _print_detection(samples)
    _print_structure(samples)
    _print_entropy(samples)

def print_grouped_analysis(samples: list[bytes]) -> None:
    """Auto-route: single protocol -> normal report; mixed -> grouped."""
    groups = identify.group_by_protocol(samples)
    if len(groups) <= 1:
        only = next(iter(groups), identify.UNKNOWN)
        label = "UnknownProtocol" if only == identify.UNKNOWN else only
        print_analysis(samples, name=label)
        return

    # Summary table first.
    print(f"[+] Loaded {len(samples)} samples across {len(groups)} group(s)")
    print()
    rows = sorted(
        groups.items(),
        key=lambda kv: (kv[0] == identify.UNKNOWN, -len(kv[1])),
    )
    name_w = max(len(p) for p, _ in rows) + 2
    print(f"  {'Protocol':<{name_w}}{'Samples':>8}  Sizes")
    print(f"  {'-' * name_w}{'-' * 8}  {'-' * 40}")
    for proto, items in rows:
        sizes = sorted({len(s) for _, s in items})
        head = ", ".join(str(n) for n in sizes[:5])
        tail = f", … ({len(sizes)} distinct)" if len(sizes) > 5 else ""
        print(f"  {proto:<{name_w}}{len(items):>8}  {head}{tail}")
    print()

    # Per-group structural analysis.
    for proto, items in rows:
        group_samples = [s for _, s in items]
        print(f"=== {proto} ({len(group_samples)} sample(s)) ===")
        if len(group_samples) < 2:
            print("  (need 2+ samples for structural analysis)")
            print()
            continue
        print_analysis(group_samples, name=proto)
        print()

# ------------------------------------------------------------------
# Diff rendering
# ------------------------------------------------------------------

def print_diff(a: bytes, b: bytes, context: int = 0) -> None:
    """Print a segmented byte-level diff between two samples.

    Default (context=0) shows only the exact differing ranges — one line
    per range when the range is short (<=16 bytes), or a chunked hex dump
    at 16 bytes per line when longer.

    ``context=N`` extends each differing range by N bytes on each side
    (clamped to sample bounds) and merges overlaps, so you can see what
    surrounds a diff.
    """
    original = differential.diff_ranges(a, b)
    max_len = max(len(a), len(b))

    print(f"[+] a: {len(a)} bytes")
    print(f"[+] b: {len(b)} bytes")
    print()

    if not original:
        print(f"  (no differences across {max_len} bytes)")
        return

    ranges: list[tuple[int, int]] = list(original)
    if context > 0:
        merged: list[tuple[int, int]] = []
        for start, end in ranges:
            s = max(0, start - context)
            e = min(max_len - 1, end + context)
            if merged and s <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        ranges = merged

    cursor = 0
    for start, end in ranges:
        if start > cursor:
            print(f"  Offsets {cursor}-{start - 1}: identical ({start - cursor}B)")
        _print_diff_region(a, b, start, end)
        cursor = end + 1
    if cursor < max_len:
        print(f"  Offsets {cursor}-{max_len - 1}: identical ({max_len - cursor}B)")

    total = sum(e - s + 1 for s, e in original)
    pct = 100.0 * total / max_len if max_len else 0.0
    print()
    print(f"[+] {total} of {max_len} byte(s) differ ({pct:.1f}%)")


def _print_diff_region(a: bytes, b: bytes, start: int, end: int) -> None:
    """Print one differing (or context-extended) region."""
    slice_a = a[start:end + 1] if start < len(a) else b""
    slice_b = b[start:end + 1] if start < len(b) else b""
    count = end - start + 1

    if slice_a and not slice_b:
        if count <= 16:
            print(f"  Offsets {start}-{end}: only in a ({count}B): "
                  f"{slice_a.hex(' ').upper()}")
        else:
            print(f"  Offsets {start}-{end}: only in a ({count} bytes)")
            _print_hex_block(slice_a, start)
        return

    if slice_b and not slice_a:
        if count <= 16:
            print(f"  Offsets {start}-{end}: only in b ({count}B): "
                  f"{slice_b.hex(' ').upper()}")
        else:
            print(f"  Offsets {start}-{end}: only in b ({count} bytes)")
            _print_hex_block(slice_b, start)
        return

    # Both sides present
    overlap = min(len(slice_a), len(slice_b))
    differ = [start + i for i in range(overlap)
              if slice_a[i] != slice_b[i]]

    # Only annotate *which* bytes differ when the range was widened by
    # context — for a plain diff every byte in the range differs, so the
    # offset range alone is the annotation.
    if differ and len(differ) < count:
        if len(differ) <= 8:
            note = f"  (differ at: {', '.join(str(p) for p in differ)})"
        else:
            note = f"  ({len(differ)} of {count} differ)"
    else:
        note = ""

    if count <= 16:
        print(f"  Offsets {start}-{end}: "
              f"a={slice_a.hex(' ').upper()}  "
              f"b={slice_b.hex(' ').upper()}{note}")
    else:
        print(f"  Offsets {start}-{end}:{note}")
        for off in range(0, count, 16):
            chunk_end = min(off + 16, count)
            chunk_a = slice_a[off:chunk_end]
            chunk_b = slice_b[off:chunk_end]
            print(f"    {start + off:04x}  a: {chunk_a.hex(' ').upper()}")
            print(f"          b: {chunk_b.hex(' ').upper()}")


def _print_hex_block(data: bytes, base: int) -> None:
    """Hex dump `data`, labelled with `base` as the starting offset."""
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        print(f"    {base + off:04x}: {chunk.hex(' ').upper()}")