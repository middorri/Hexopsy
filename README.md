# Hexopsy

Infer the structure of binary protocol messages from a handful of captured
payloads. Hexopsy classifies samples into known protocols (DNS, HTTP, TLS,
SSH, and anything you add), then reports the structural layout of each
group — prefix, variable regions, candidate length fields, per-offset
entropy, and a JSON schema for one-protocol input.

Point it at a mixed **pcap / pcapng** capture and it extracts the TCP/UDP
payloads, sorts them by protocol, and reports on each group. Point it at a
homogeneous set of raw payloads and it will tell you what the message
layout looks like.

---

## Requirements

- Python 3.10 or newer (uses `X | None` type hints).
- **No third-party dependencies.** pcap and pcapng are parsed with the
  standard library.
- `readline` is used if present (POSIX only) for line editing in the panel;
  Windows users get a plain `input()`.

---

## Install

No installation needed — just run the script from the project root:

```sh
cd ~/Hexopsy
python3 main.py
```

If you have `main.py` at the package root instead, `python3 protocol_assistant/main.py`
and `python3 -m protocol_assistant.main` both work (the file bootstraps
`sys.path` so it runs from any working directory).

---

## Quick start

Running with no arguments opens an interactive command panel:

```sh
python3 main.py
```

You'll see:

```
protocol_assistant 0.1.0 — DNS structural analyzer
Loaded 0 samples. Type `help` for commands, `exit` to quit.

$>
```

The fastest path is to feed it a capture:

```sh
python3 main.py --samples capture.pcap
```

Every TCP or UDP packet in the capture becomes one sample. The panel
immediately prints the per-protocol summary:

```
$> load capture.pcap
  capture.pcap: extracted 847 payload(s) from capture
  Protocol            Samples  Sizes
  ----------------    -------  -----
  HTTP                    312  142, 178, 210, 244, 312, … (47 distinct)
  DNS                     184  23, 29, 45, 52, 74, 96
  TLS                     279  42, 88, 138, …, 517, 583, 640
  Unknown                  72  14, 18, 22, 30, 46, …

$> analyze
$> schema DNS
$> diff 0 1
$> exit
```

The same thing works from the panel with hex input too:

```
$> load --hexfile dns_queries.txt
  loaded 12 hex sample(s) from dns_queries.txt.
$> group
  Protocol            Samples  Sizes
  ----------------    -------  -----
  DNS                      12  23, 29, 33, 46, 52, 74
$> analyze
```

Pre-loaded samples can come from files, directories, globs, and captures,
and can be mixed:

```sh
python3 main.py --samples capture.pcap
python3 main.py --samples "captures/*.pcap"
python3 main.py --samples dns_samples/ --samples extra.bin
```

![Screenshot 1](images/Screenshot_1.png)

One-shot subcommands are available for scripting:

```sh
python3 main.py analyze capture.pcap
python3 main.py schema dns_samples/*.bin --name DNS
python3 main.py diff a.bin b.bin
```

---

## Sample format

Hexopsy accepts either a **packet capture** (pcap or pcapng) or a set of
**bare payloads**, one per file or per hex line.

| Source                       | Method                                              |
|------------------------------|-----------------------------------------------------|
| pcap / pcapng capture        | `--samples capture.pcap` or `load capture.pcap`     |
| Binary files                 | `--samples path/to/dir/` or `load <dir>`            |
| Hex strings                  | `--hex "AB CD ..."` or `load --hex ...`             |
| Hex text file (one per line) | `load --hexfile path.txt`                           |
| Mixed                        | Any combination of the above                        |

For a capture, one TCP or UDP payload becomes one sample. Packets without
an application payload (pure ACKs, ARP, ICMP, ESP) are dropped.

For bare-payload input, hex accepts spaces, colons, tabs, newlines, and `0x`
prefixes — all stripped before parsing. Blank lines in `--hexfile` are
ignored. A file that *looks* like ASCII hex text (`5a`, `ab`, `cd`, ...) is
detected and refused with a hint, so a mislabelled `.txt` doesn't silently
produce garbage.

---

## Direct capture input

`--samples` and `load` accept `.pcap` and `.pcapng` files directly. The
parser is pure standard library and handles:

- Classic pcap, both endiannesses, microsecond and nanosecond timestamps
- pcapng, multiple sections, multiple interfaces per section
- Ethernet (with 802.1Q / QinQ VLAN tags), raw IP, Linux SLL / SLL2

If you capture with `tcpdump -i any`, you'll get SLL2 frames — those are
handled, no conversion needed.

### When to fall back to tshark

The pcap reader does **not** perform TCP reassembly. A single TCP message
that spans multiple segments becomes multiple samples, each a fragment.
For protocols where you want one sample per *message* rather than per
*packet*, or you need to pre-filter before extracting, use tshark:

```sh
# One HTTP request per line
tshark -r capture.pcap -Y "http.request" -T fields -e tcp.payload > http.txt

# TLS ClientHello records
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields -e tcp.payload > tls.txt

# DNS over UDP
tshark -r capture.pcap -Y "dns && udp" -T fields -e udp.payload > dns.txt
```

Then feed the files to Hexopsy:

```
$> load --hexfile http.txt
$> load --hexfile tls.txt
$> load --hexfile dns.txt
$> group
$> sort
$> analyze
```

Or in one shot:

```sh
python3 main.py analyze --hex $(awk 'NF' dns.txt)
```

> **HTTPS is opaque.** Encrypted traffic shows up as `TLS`, not `HTTP` —
> the HTTP request line is inside the encrypted record. Only plaintext HTTP
> is classified as `HTTP`.

---

## Commands

### Panel commands

| Command                       | What it does                                            |
|-------------------------------|---------------------------------------------------------|
| `load <path-or-glob>`         | Load files, dirs, globs, or pcap/pcapng captures        |
| `load --hex <h> ...`          | Load one or more raw hex strings                        |
| `load --hexfile <p>`          | Load a text file with one hex string per line           |
| `list`                        | Show loaded samples with their detected protocol        |
| `list --full`                 | Also print a hex dump of each sample                    |
| `list --protocol NAME`        | Show only samples identified as NAME                    |
| `group`                       | Summary table: protocol, sample count, sizes            |
| `sort`                        | Reorder loaded samples by (protocol, length)            |
| `diff <a> <b> [--context N]`  | Byte-level diff of two samples by index                 |
| `clear`                       | Drop all loaded samples                                 |
| `analyze`                     | Structural report, grouped by protocol                  |
| `schema [<protocol>]`         | JSON schema for one protocol (needs 3+ samples)         |
| `help`                        | Show the command list                                   |
| `exit`, `quit`, `q`           | Leave the panel                                         |

### One-shot subcommands

| Command   | Needs                     | What it prints                                  |
|-----------|---------------------------|-------------------------------------------------|
| `analyze` | ≥ 2 samples               | Group summary + per-protocol structural report  |
| `schema`  | ≥ 3 samples, one protocol | JSON schema for the message layout              |
| `diff`    | exactly 2 samples         | Byte-level diff between two samples             |

All three accept files, captures, and `--hex` in any combination. `schema`
refuses mixed-protocol input — use `group` inside the panel first to pick
one, or pass `--name <proto>` after filtering the input to one protocol.

#### `diff` options

- `--context N` — extend each differing range by N bytes on each side.
  Default is 0 (show only the differing bytes). Overlapping context ranges
  are merged into a single block.

```
$ python3 main.py diff a.bin b.bin --context 3
[+] a: 20 bytes
[+] b: 20 bytes

  Offsets 0-3: identical (4B)
  Offsets 4-7: a=41 42 43 44  b=41 42 43 45  (differ at: 7)
  Offsets 8-15: identical (8B)
  Offsets 16-19: only in a (4B): DE AD BE EF

[+] 5 of 20 byte(s) differ (25.0%)
```

---

## Reading the report

```
=== DNS (12 sample(s)) ===
[+] Protocol: DNS
[+] Samples loaded: 12
[+] Sizes: [23, 29, 33, 46, 52, 74]
[+] Detected protocol: DNS (12/12 samples matched)
[+] Variable regions: ['0-1', '12-...']
[+] No length field candidates
[+] Entropy (avg/message): 2.61 bits/byte
[+] Per-offset entropy:
    offset  0: 3.58  ###########################
    offset  1: 3.58  ###########################
    offset  2: 0.00
    offset  3: 0.00
    offset  4: 0.00
    offset  5: 0.00
    offset  6: 0.00
    offset 11: 0.00
    offset 12: 1.58  ############
    ...
```

### Per-offset entropy bar chart

- `0.00` → constant byte (header field, magic, fixed count)
- `~1.00` → varies a little (length bytes, single chars, small ints)
- `~8.00` → looks random (payload, nonce, compressed data)

### Variable regions

A contiguous range of offsets where at least two samples disagree, **or**
where some samples are shorter than others. This is where the payload
starts, and where length-prefixed structures (like DNS QNAMEs) make the
byte-at-a-time picture look ragged — that's a property of the format, not
a bug in the report.

### Length field candidates

Hexopsy tests every (offset, width ∈ {1,2,4}, endianness, mode) tuple
against all samples and reports the ones that explain **every** sample.
Common hits:

- `mode=total` — the field holds `len(sample)` (e.g. DNS-over-TCP prefix,
  many proprietary TLVs)
- `mode=remaining` — the field holds `len(sample) - offset - width`
  (TLV lengths, ASN.1-style content lengths)

Use `schema` on a homogeneous set to turn a candidate into a JSON schema
field.

### Grouped output for mixed captures

When the loaded samples span more than one protocol, `analyze` prints a
summary table first, then a per-protocol report:

```
[+] Loaded 847 samples across 5 group(s)
  Protocol            Samples  Sizes
  ----------------    -------  -----
  HTTP                    312  142, 178, 210, …
  DNS                     184  23, 29, 45, 52, 74, 96
  ...
  Unknown                  72  14, 18, 22, 30, 46, …

=== HTTP (312 sample(s)) ===
...

=== DNS (184 sample(s)) ===
...
```

`schema` requires a single protocol — pass the protocol name after `group`
tells you what's there:

```
$> group
$> schema DNS
```

---

## Supported protocols

Hexopsy ships with structural matchers for these protocols. The engine
runs **all** matchers and picks the **highest-confidence** match; ties are
broken by the order in `DETECTORS`. The runner-up (if any) is recorded in
`metadata["_alternatives"]` on the winning detection so you can see what
else fired.

| Protocol           | Matcher validates                                          |
|--------------------|------------------------------------------------------------|
| `HTTP`             | Method + space (`GET `, `POST `, …) or `HTTP/x.y` status   |
| `TLS`              | Content type in {20, 21, 22, 23}, major version 3          |
| `SSH`              | Starts with `SSH-` banner                                  |
| `DNS`              | 12-byte header, QDCOUNT=1, question section parses cleanly |
| `ICMP Echo`        | Type 0 or 8, code 0, one's-complement checksum folds to 0xFFFF |

`TLS` carries a `metadata["handshake_type"]` field (`ClientHello`,
`ServerHello`, `Certificate`, …) — the protocol name is always `TLS`, but
you can see the handshake phase from the metadata. ClientHello records
also carry parsed extensions (`server_name`, `alpn`, `supported_versions`)
when present.

Anything else is labeled `Unknown`. The structural analysis still runs on
`Unknown` samples — only the name is missing. `Unknown` means "a TCP/UDP
payload that didn't match any matcher"; packets with no application
payload never reach the matcher.

---

![Screenshot 2](images/Screenshot_2.png)

## Adding a protocol!

Define a detector function that returns a `Detection` (or `None`), then
register it on `DETECTORS` in `protocol_assistant/analysis/identify.py`:

```python
def detect_redis(data: bytes) -> Optional[Detection]:
    if not data or data[0:1] not in (b"*", b"+", b"-", b":", b"$"):
        return None
    return Detection("Redis", 0.90, ["Redis RESP prefix"], {})

DETECTORS.append(detect_redis)
```

Confidence is what the engine compares across detectors — a matcher that
only checks a prefix should return a lower confidence than one that
validates a full header. Ties in confidence fall back to the order in
`DETECTORS`, so place more-specific matchers earlier.

Keep matchers cheap and structural: validate a byte layout, not just a
magic prefix. A permissive matcher ("starts with `GET `") will misfire on
random binary that happens to share the prefix; a structural one (validate
the QDCOUNT, the checksum, the record length) is much harder to hit by
accident.

After adding, restart the panel — the registry is read at import time.
No other changes are required: `classify()`, `group_by_protocol()`,
`analyze`'s grouping, `sort`, and `diff`'s per-sample protocol label all
pick up the new matcher.

---

## Project layout

```
~/Hexopsy/
  main.py                  CLI + interactive panel
  README.md
  protocol_assistant/
    analysis/
      identify.py          Protocol registry, matchers, classify/group
      differential.py      Common prefix/suffix, variable regions, pairwise diff
      entropy.py           Shannon entropy (per-message, per-offset)
      length_detection.py  Search for length fields
      byte_frequency.py    Per-sample byte frequency stats
    core/
      loader.py            Files, hex strings, hex text files, captures
      pcap_reader.py       pcap / pcapng payload extraction
      sample_manager.py    Group and filter samples
    inference/
      schema_builder.py    Findings → JSON schema
    reporting/
      report.py            Console output (grouped + single-protocol + diff)
```

---

## Known limitations

- **No TCP reassembly.** A single TCP message that spans multiple segments
  becomes multiple samples. For message-level samples, extract with
  `tshark -T fields` first.
- **Skipped at the packet layer.** Fragmented IPv4, IPv6 extension headers
  beyond Hop-by-Hop / Routing / Fragment / Destination Options, AH, ESP,
  and non-IP link layers (PPI, USB, 802.11) never produce a payload. Use
  tshark to extract from those.
- **Single protocol per schema.** `schema` on mixed input exits with an
  error; pick one protocol via the panel's `schema <protocol>` or by
  filtering the input.
- **Encrypted payloads look random.** TLS record payloads after the
  handshake are indistinguishable from noise; you'll see entropy near 8.00
  and no meaningful structure.
- **Length-field search is exhaustive.** O(offsets × widths × endians ×
  modes × samples) per run. Fast for tens of samples, slow past a few
  hundred.
- **Matchers are structural, not adversarial.** A byte pattern designed
  to fool `detect_tls` will succeed. The intent is to sort captured
  traffic, not to prove a payload is not a given protocol.
- **Confidence is heuristic.** The numbers (0.99, 0.95, 0.70, …) are
  hand-picked to give a sensible ranking, not calibrated probabilities.

---

## License

MIT — see [LICENSE](LICENSE) for the full text.

```
MIT License

Copyright (c) 2025 k3pt

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```