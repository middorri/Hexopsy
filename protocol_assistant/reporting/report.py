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
    matches = identify.identify(samples)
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