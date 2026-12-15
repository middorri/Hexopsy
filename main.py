"""Command-line interface — interactive panel + one-shot commands."""
import argparse
import glob
import json
import os
import shlex
import sys

# ---------------------------------------------------------------------------
# Make `python3 path/to/protocol_assistant/main.py` work from any directory.
# When run as a script (not `-m`), Python only puts this file's own directory
# on sys.path, so the `protocol_assistant` package itself is not importable.
# Adding its parent fixes that without affecting `-m` or installed runs.
# ---------------------------------------------------------------------------
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import readline  # noqa: F401  — line editing + history in the panel (POSIX)
except ImportError:
    pass

from protocol_assistant.analysis import identify, length_detection
from protocol_assistant.core import loader
from protocol_assistant.inference import schema_builder
from protocol_assistant.reporting import report

VERSION = "0.1.0"
_PREVIEW_BYTES = 16

# ==========================================================================
# Loading helpers (shared by CLI and panel)
# ==========================================================================
def _load_hex_samples(hex_strings: list[str]) -> list[bytes]:
    samples = []
    for h in hex_strings:
        try:
            samples.append(loader.load_from_hex(h))
        except ValueError as e:
            sys.exit(f"error: bad hex string: {e}\n"
                     "  hex accepts spaces, colons, tabs, newlines, 0x")
    return samples


def _load_file_samples(paths: list[str]) -> list[bytes]:
    samples: list[bytes] = []
    for p in paths:
        try:
            data = loader.load_from_file(p)
        except FileNotFoundError:
            sys.exit(f"error: file not found: {p}")
        except IsADirectoryError:
            sys.exit(f"error: is a directory: {p}")
        except OSError as e:
            sys.exit(f"error: cannot read {p}: {e}")

        if loader.is_capture(data):
            payloads = loader.extract_payloads(data)
            if not payloads:
                sys.exit(f"error: {p}: capture parsed but no TCP/UDP payloads")
            sys.stderr.write(f"note: {p}: extracted {len(payloads)} payload(s)\n")
            samples.extend(payloads)
        else:
            samples.append(data)
    return samples


def _expand_paths(pattern: str) -> list[str]:
    """Resolve a path, a directory, or a shell glob into a list of files."""
    if os.path.isdir(pattern):
        return sorted(
            os.path.join(pattern, name)
            for name in os.listdir(pattern)
            if os.path.isfile(os.path.join(pattern, name))
        )
    matches = sorted(glob.glob(pattern))
    return matches or [pattern]

_HEX_CHARS = set("0123456789abcdefABCDEF")

def _looks_like_hex_text(data: bytes) -> bool:
    """Heuristic: is this an ASCII text file whose payload is hex?

    True when every non-whitespace byte is a hex digit or a separator
    (`:` is common in hex dumps). Real binary DNS payloads contain
    non-printable bytes (label-length prefixes, flags), so they fail
    this check.
    """
    if not data:
        return False
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    non_ws = [c for c in text if not c.isspace()]
    return bool(non_ws) and all(c in _HEX_CHARS or c == ":" for c in non_ws)


def _panel_load_files(pattern: str) -> list[bytes]:
    """Load files (expanding pcap/pcapng). Prints and continues on error."""
    out: list[bytes] = []
    for p in _expand_paths(pattern):
        try:
            data = loader.load_from_file(p)
        except FileNotFoundError:
            print(f"  file not found: {p}")
            continue
        except IsADirectoryError:
            print(f"  is a directory: {p}")
            continue
        except OSError as e:
            print(f"  cannot read {p}: {e}")
            continue

        if loader.is_capture(data):
            payloads = loader.extract_payloads(data)
            if not payloads:
                print(f"  {p}: capture parsed but no TCP/UDP payloads")
                continue
            print(f"  {p}: extracted {len(payloads)} payload(s) from capture")
            out.extend(payloads)
            _print_group_summary(payloads)
            continue

        if _looks_like_hex_text(data):
            n = sum(1 for line in data.splitlines() if line.strip())
            print(f"  note: {p} looks like ASCII hex text ({n} line(s)), not binary.")
            print(f"        Load it as hex:   load --hexfile {p}")
            print(f"        Or convert first: xxd -r -p {p} {p}.bin")
            continue

        out.append(data)
    return out


# ==========================================================================
# Interactive panel
# ==========================================================================
_PANEL_HELP = """\
commands:
  load <path-or-glob>          load files, dirs, globs, or pcap/pcapng captures
  load --hex <hex> ...         load raw hex strings
  load --hexfile <path>        load a text file with one hex string per line
  list                         show loaded samples (with protocol per row)
  list -f, --full              show full hex dump of each sample
  list -p, --protocol NAME     show only samples identified as NAME (DNS, TLS, …)
  group                        summarize samples per detected protocol
  sort                         reorder loaded samples by (protocol, length)
  diff <a> <b> [--context N]   byte diff two samples by index
  clear                        drop all loaded samples
  analyze                      structural report, grouped by protocol
  schema [<protocol>]          JSON schema (needs 3+ samples of ONE protocol)
  help                         show this message
  exit, quit, q                leave the panel
"""


def _panel_banner(samples: list[bytes]) -> None:
    n = len(samples)
    print(f"protocol_assistant {VERSION} — DNS structural analyzer")
    print(f"Loaded {n} sample{'s' if n != 1 else ''}. "
          "Type `help` for commands, `exit` to quit.")
    print()


def _panel_list(samples: list[bytes], rest: list[str]) -> None:
    full = False
    protocol: str | None = None

    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg in ("--full", "-f"):
            full = True
            i += 1
        elif arg in ("--protocol", "-p"):
            if i + 1 >= len(rest):
                print("  --protocol needs a name, e.g. `list -p DNS`")
                return
            protocol = rest[i + 1]
            i += 2
        elif arg.startswith("--protocol="):
            protocol = arg.split("=", 1)[1]
            i += 1
        elif arg.startswith("-p="):
            protocol = arg.split("=", 1)[1]
            i += 1
        else:
            print(f"  unknown list option: {arg!r}. Try `list`, `list -f`, or `list -p DNS`.")
            return

    if not samples:
        print("  (no samples loaded)")
        return

    labels = [identify.classify(s) for s in samples]

    if protocol is not None:
        wanted = protocol.lower()
        indices = [idx for idx, lbl in enumerate(labels) if lbl.lower() == wanted]
        if not indices:
            available = sorted(set(labels))
            print(f"  no samples identified as {protocol!r}.")
            if available:
                print(f"  available: {', '.join(available)}")
            return
        print(f"  ({len(indices)} of {len(samples)} sample(s) match {protocol!r})")
    else:
        indices = list(range(len(samples)))

    proto_w = max(8, max(len(labels[idx]) for idx in indices))

    for idx in indices:
        s = samples[idx]
        proto = labels[idx]
        if full:
            _print_full_dump(idx, proto, proto_w, s)
        else:
            preview = s[:_PREVIEW_BYTES].hex(" ")
            ellipsis = " …" if len(s) > _PREVIEW_BYTES else ""
            print(f"  [{idx}] {proto:<{proto_w}} {len(s):>5} B   {preview}{ellipsis}")

def _print_full_dump(index: int, proto: str, proto_w: int, data: bytes) -> None:
    """Print one sample as a hex dump: offset, hex bytes, ASCII."""
    print(f"  [{index}] {proto:<{proto_w}} {len(data):>5} B")
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hex_part = chunk.hex(" ")
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"      {off:04x}: {hex_part:<47}  {ascii_part}")

def _print_group_summary(samples: list[bytes]) -> None:
    groups = identify.group_by_protocol(samples)
    rows = sorted(groups.items(),
                  key=lambda kv: (kv[0] == identify.UNKNOWN, -len(kv[1])))
    name_w = max(len(p) for p, _ in rows) + 2
    print(f"  {'Protocol':<{name_w}}{'Samples':>8}  Sizes")
    print(f"  {'-' * name_w}{'-' * 8}  {'-' * 40}")
    for proto, items in rows:
        sizes = sorted({len(s) for _, s in items})
        head = ", ".join(str(n) for n in sizes[:5])
        tail = f", … ({len(sizes)} distinct)" if len(sizes) > 5 else ""
        print(f"  {proto:<{name_w}}{len(items):>8}  {head}{tail}")


def _panel_group(samples: list[bytes]) -> None:
    if not samples:
        print("  (no samples loaded)")
        return
    _print_group_summary(samples)


def _panel_sort(samples: list[bytes]) -> None:
    if not samples:
        print("  (no samples loaded)")
        return
    annotated = [
        (identify.classify(s) == identify.UNKNOWN,
         identify.classify(s),
         len(s),
         i,
         s)
        for i, s in enumerate(samples)
    ]
    annotated.sort(key=lambda t: t[:4])
    samples[:] = [t[4] for t in annotated]
    print(f"  sorted {len(samples)} sample(s) by (protocol, length).")

def _panel_handle_load(rest: list[str]) -> list[bytes]:
    if not rest:
        print("  usage: load <path-or-glob>")
        print("         load --hex <hexstring> ...")
        print("         load --hexfile <path> ...")
        return []

    if rest[0] == "--hex":
        out = []
        for h in rest[1:]:
            try:
                out.append(loader.load_from_hex(h))
            except ValueError as e:
                print(f"  bad hex string: {e}")
                return []
        print(f"  loaded {len(out)} hex sample(s).")
        return out

    if rest[0] == "--hexfile":
        if len(rest) < 2:
            print("  usage: load --hexfile <path>")
            return []
        out = []
        for path in rest[1:]:
            try:
                new = loader.load_hex_lines(path)
            except OSError as e:
                print(f"  cannot read {path}: {e}")
                continue
            except ValueError as e:
                print(f"  bad hex in {e}")
                continue
            out.extend(new)
            print(f"  loaded {len(new)} hex sample(s) from {path}.")
        return out

    out = []
    for pattern in rest:
        out.extend(_panel_load_files(pattern))
    print(f"  loaded {len(out)} binary file(s).")
    return out

def _panel_diff(samples: list[bytes], rest: list[str]) -> None:
    if len(samples) < 2:
        print("  need at least 2 samples. Try `load <path>` first.")
        return

    context = 0
    indices: list[int] = []
    i = 0
    while i < len(rest):
        if rest[i] == "--context" and i + 1 < len(rest):
            try:
                context = int(rest[i + 1])
            except ValueError:
                print(f"  bad --context: {rest[i + 1]!r}")
                return
            i += 2
        else:
            try:
                indices.append(int(rest[i]))
            except ValueError:
                print(f"  expected sample index, got {rest[i]!r}. "
                      "Run `list` first.")
                return
            i += 1

    if len(indices) != 2:
        print("  usage: diff <idx_a> <idx_b> [--context N]")
        return

    ia, ib = indices
    if not (0 <= ia < len(samples) and 0 <= ib < len(samples)):
        print(f"  index out of range (have {len(samples)} samples)")
        return

    report.print_diff(samples[ia], samples[ib], context=context)

def _panel_run(samples: list[bytes],
               initial_files: list[str],
               initial_hex: list[str]) -> None:
    for f in initial_files:
        samples.extend(_panel_load_files(f))
    for h in initial_hex:
        try:
            samples.append(loader.load_from_hex(h))
        except ValueError as e:
            print(f"  bad hex string: {e}")

    _panel_banner(samples)

    while True:
        try:
            line = input("$> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as e:
            print(f"  parse error: {e}")
            continue
        cmd, rest = parts[0].lower(), parts[1:]

        if cmd in ("exit", "quit", "q"):
            return
        if cmd in ("help", "?", "h"):
            print(_PANEL_HELP)
        elif cmd in ("list", "ls"):
            _panel_list(samples, rest)
        elif cmd == "group":
            _panel_group(samples)
        elif cmd == "sort":
            _panel_sort(samples)
        elif cmd == "load":
            samples.extend(_panel_handle_load(rest))
        elif cmd == "clear":
            samples.clear()
            print("  cleared.")
        elif cmd == "analyze":
            if len(samples) < 2:
                print("  need at least 2 samples (try `load <path>`)")
                continue
            report.print_grouped_analysis(samples)
        
        elif cmd == "schema":
            if len(samples) < 3:
                print("  need at least 3 samples for schema inference")
                continue
            groups = identify.group_by_protocol(samples)
            if rest:
                if rest[0] not in groups:
                    print(f"  no group named {rest[0]!r}. Run `group` to list.")
                    continue
                proto = rest[0]
                group_samples = [s for _, s in groups[proto]]
            elif len(groups) == 1:
                proto = next(iter(groups))
                group_samples = samples
            else:
                print(f"  {len(groups)} protocol group(s) loaded — pick one:")
                print(f"  schema <protocol>   (run `group` to see names)")
                continue
            if len(group_samples) < 3:
                print(f"  {proto} has only {len(group_samples)} sample(s); need 3+")
                continue
            candidates = length_detection.detect_length_fields(group_samples)
            chosen = candidates[0] if candidates else None
            print(json.dumps(
                schema_builder.infer_schema(proto, group_samples, chosen),
                indent=2,
            ))
        elif cmd == "diff":
            _panel_diff(samples, rest)
        else:
            print(f"  unknown command: {cmd!r}. Type `help`.")


# ==========================================================================
# One-shot subcommands
# ==========================================================================
def _collect(args: argparse.Namespace) -> list[bytes]:
    return _load_hex_samples(args.hex or []) + _load_file_samples(args.files or [])


def _require_samples(samples: list[bytes], minimum: int) -> None:
    if not samples:
        sys.exit(
            "error: no samples provided\n"
            "  Files:     protocol_assistant <cmd> a.bin b.bin c.bin\n"
            "  Captures:  protocol_assistant <cmd> capture.pcap\n"
            "  Hex:       protocol_assistant <cmd> --hex <hex> --hex <hex>\n"
            "  Panel:     protocol_assistant                (interactive)"
        )
    if len(samples) < minimum:
        sys.exit(
            f"error: need at least {minimum} samples, got {len(samples)}\n"
            "  For a capture, one packet's TCP/UDP payload == one sample."
        )


def _resolve_name(args: argparse.Namespace, samples: list[bytes]) -> str:
    if args.name:
        return args.name
    return identify.best_match(samples) or "UnknownProtocol"


def cmd_analyze(args: argparse.Namespace) -> None:
    samples = _collect(args)
    _require_samples(samples, 2)
    report.print_grouped_analysis(samples)


def cmd_schema(args: argparse.Namespace) -> None:
    samples = _collect(args)
    _require_samples(samples, 3)
    groups = identify.group_by_protocol(samples)
    if len(groups) > 1:
        names = ", ".join(sorted(groups))
        sys.exit(
            f"error: {len(groups)} protocol group(s) in input: {names}\n"
            "  Schema inference needs 3+ samples of ONE protocol.\n"
            "  Filter your input to one protocol and try again."
        )
    default = next(iter(groups), identify.UNKNOWN)
    proto = args.name or (default if default != identify.UNKNOWN else "UnknownProtocol")
    candidates = length_detection.detect_length_fields(samples)
    chosen = candidates[0] if candidates else None
    print(json.dumps(schema_builder.infer_schema(proto, samples, chosen), indent=2))

def cmd_diff(args: argparse.Namespace) -> None:
    samples = _collect(args)
    if len(samples) != 2:
        sys.exit(
            f"error: diff needs exactly 2 samples, got {len(samples)}\n"
            "  Files:  protocol_assistant diff a.bin b.bin\n"
            "  Hex:    protocol_assistant diff --hex 4142 4344\n"
            "  Mixed:  protocol_assistant diff a.bin --hex 4344"
        )
    report.print_diff(samples[0], samples[1], context=args.context)
# ==========================================================================
# Parser
# ==========================================================================
_EPILOG = """\
modes:
  (default)    opens an interactive command panel; type `help` inside
  analyze      one-shot structural report
  schema       one-shot JSON schema (needs 3+ samples of one protocol)
  diff         byte-level comparison of two samples

examples:
  protocol_assistant                                 # open panel, empty
  protocol_assistant --samples capture.pcap          # open panel with capture
  protocol_assistant --samples dns_samples/          # open panel with files
  protocol_assistant analyze capture.pcap            # one-shot from capture
  protocol_assistant analyze dns_samples/*.bin       # one-shot from files
  protocol_assistant diff a.bin b.bin                # byte diff two files
  protocol_assistant diff --hex 4142 4143            # byte diff two hex strings
  protocol_assistant diff a.bin b.bin --context 4    # 4 bytes of context

inside the panel:
  $> load capture.pcap
  $> list
  $> diff 0 1
  $> group
  $> analyze
  $> schema DNS
  $> exit
"""

def _add_sample_args(sp: argparse.ArgumentParser, with_name: bool = False) -> None:
    sp.add_argument("files", nargs="*", metavar="FILE",
                    help="binary sample files")
    sp.add_argument("--hex", nargs="*", metavar="HEX",
                    help="hex strings (spaces, colons, tabs, newlines, 0x stripped)")
    if with_name:
        sp.add_argument("--name", default=None, metavar="NAME",
                        help="override auto-detected protocol name (schema only)")
        
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="protocol_assistant",
        description="Infer the structure of DNS messages from sample payloads.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    p.add_argument(
        "--samples", action="append", metavar="PATH",
        help="file, directory, or glob of samples to preload into the "
             "interactive panel (may be repeated)",
    )

    sub = p.add_subparsers(dest="cmd", required=False, metavar="COMMAND")

    sp = sub.add_parser("analyze",
                        help="Compare samples and print a structural report.")
    _add_sample_args(sp, with_name=False)
    sp.set_defaults(func=cmd_analyze)

    sp = sub.add_parser("schema",
                        help="Emit a JSON schema (needs 3+ samples of one protocol).")
    _add_sample_args(sp, with_name=True)
    sp.set_defaults(func=cmd_schema)
    sp = sub.add_parser(
        "diff",
        help="Show byte-level differences between two samples.",
    )
    _add_sample_args(sp, with_name=False)
    sp.add_argument(
        "--context", type=int, default=0, metavar="N",
        help="bytes of matching context to show around each diff "
             "(default 0: show only the differing bytes)",
    )
    sp.set_defaults(func=cmd_diff)

    return p

def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if not args.cmd:
        _panel_run([], args.samples or [], [])
        return
    args.func(args)


if __name__ == "__main__":
    main()
