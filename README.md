# Hexopsy

Infer the structure of binary protocol messages from a handful of captured
payloads. Hexopsy classifies samples into known protocols (DNS, HTTP, TLS,
SSH, ICMP Echo, and anything you add), then reports the structural layout of
each group — prefix, variable regions, candidate length fields, per-offset
entropy, and a JSON schema for one-protocol input.

Point it at a mixed pcap extraction and it will sort samples by protocol for
you. Point it at a homogeneous set and it will tell you what the message
layout looks like.

---

## Requirements

- Python 3.10 or newer (uses `X | None` type hints).
- No third-party dependencies. `readline` is used if present (POSIX only) for
  line editing in the panel; Windows users get a plain `input()`.
- `tshark` and/or `scapy` only if you need to extract payloads from a pcap.

---

## Install

From the project root:

```sh
pip install -e .
```

Or just run the script — `main.py` bootstraps `sys.path` so it works from
anywhere:

```sh
python3 protocol_assistant/main.py
```

---

## Quick start

Running with no arguments opens an interactive command panel:

```sh
python3 protocol_assistant/main.py
```

You'll see:

```
protocol_assistant 0.1.0 — DNS structural analyzer
Loaded 0 samples. Type `help` for commands, `exit` to quit.

dns>
```

Load samples inside the panel, then analyze:

```
dns> load --hexfile dns_queries.txt
  loaded 12 hex sample(s) from dns_queries.txt.
dns> group
  Protocol            Samples  Sizes
  ----------------    -------  -----
  DNS                      12  23, 29, 33, 46, 52, 74
dns> analyze
```

Pre-load samples with `--samples` (file, directory, or shell glob; repeatable):

```sh
python3 protocol_assistant/main.py --samples dns_samples/
python3 protocol_assistant/main.py --samples "captures/*.bin" --samples extra.bin
```

One-shot subcommands are also available for scripting:

```sh
python3 protocol_assistant/main.py analyze dns_samples/*.bin
python3 protocol_assistant/main.py schema dns_samples/*.bin --name DNS
```

---

## Sample format

Hexopsy expects **the bare protocol payload**, one message per file or per
hex line. Not a pcap file, not a full Ethernet frame, not a UDP datagram
with its header still attached.

| Source                       | Method                                    |
|------------------------------|-------------------------------------------|
| Binary files                 | `--samples path/to/dir/` or `load <dir>`  |
| Hex strings                  | `--hex "AB CD ..."` or `load --hex ...`   |
| Hex text file (one per line) | `load --hexfile path.txt`                 |
| Mixed                        | Any combination of the above              |

Hex accepts spaces, colons, tabs, newlines, and `0x` prefixes — all stripped
before parsing. Blank lines in `--hexfile` are ignored.

A file that *looks* like ASCII hex text (`5a`, `ab`, `cd`, ...) is detected
and refused with a hint, so a mislabelled `.txt` doesn't silently produce
garbage results.

---

## Extracting payloads from a pcap

The tool never parses pcap directly. Use `tshark` (or `scapy`) to pull
payloads first — one hex string per line:

```sh
# DNS over UDP
tshark -r capture.pcap -Y "dns && udp" -T fields -e udp.payload > dns.txt

# HTTP requests (plaintext, usually port 80)
tshark -r capture.pcap -Y "http.request" -T fields -e tcp.payload > http.txt

# TLS ClientHello
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields -e tcp.payload > tls.txt

# SSH banner (first server data segment of a session)
tshark -r capture.pcap -Y "tcp.port == 22 && tcp.len > 0" -T fields -e tcp.payload > ssh.txt
```

Then load all of them at once, or a combined file:

```sh
cat dns.txt http.txt tls.txt > mixed.txt
```

```
dns> load --hexfile mixed.txt
dns> group
dns> sort
dns> analyze
```

Or in one shot (only works cleanly when the file is homogeneous):

```sh
python3 protocol_assistant/main.py analyze --hex $(awk 'NF' dns.txt)
```

> **HTTPS is opaque.** Encrypted traffic shows up as `TLS`, not `HTTP` —
> the HTTP request line is inside the encrypted record. Only plaintext HTTP
> is classified as `HTTP`.

---

## Commands

### Panel commands

| Command                | What it does                                            |
|------------------------|---------------------------------------------------------|
| `load <path-or-glob>`  | Load binary sample files (directories and globs work)   |
| `load --hex <h> ...`   | Load one or more raw hex strings                        |
| `load --hexfile <p>`   | Load a text file with one hex string per line           |
| `list`                 | Show loaded samples with their detected protocol        |
| `group`                | Summary table: protocol, sample count, sizes            |
| `sort`                 | Reorder loaded samples by (protocol, length)            |
| `clear`                | Drop all loaded samples                                 |
| `analyze`              | Structural report, grouped by protocol                  |
| `schema [<protocol>]`  | JSON schema for one protocol (needs 3+ samples)         |
| `help`                 | Show the command list                                   |
| `exit`, `quit`, `q`    | Leave the panel                                         |

### One-shot subcommands

| Command   | Needs                     | What it prints                                 |
|-----------|---------------------------|------------------------------------------------|
| `analyze` | ≥ 2 samples               | Group summary + per-protocol structural report |
| `schema`  | ≥ 3 samples, one protocol | JSON schema for the message layout             |

`schema` refuses mixed-protocol input — use `group` inside the panel first
to pick one, then pass `--name <proto>` if you're running it one-shot.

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

---

## Supported protocols

Hexopsy ships with structural matchers for these protocols. Registry order
in `identify.py` decides priority — the first matcher that returns True
wins, so specific matchers sit before generic ones (e.g. `TLS ClientHello`
before `TLS`).

| Protocol           | Matcher validates                                          |
|--------------------|------------------------------------------------------------|
| `HTTP`             | Method + space (`GET `, `POST `, …) or `HTTP/x.y` status   |
| `TLS ClientHello`  | Record type 0x16, version 0x03 0x0X, handshake type 0x01   |
| `TLS ServerHello`  | Same record shape, handshake type 0x02                     |
| `TLS`              | Content type in {20, 21, 22, 23}, major version 3          |
| `SSH`              | Starts with `SSH-` banner                                  |
| `DNS`              | 12-byte header, QDCOUNT=1, question section parses cleanly |
| `ICMP Echo`        | Type 0 or 8, code 0, one's-complement checksum folds to 0xFFFF |

Anything else is labeled `Unknown`. The structural analysis still runs on
`Unknown` samples — only the name is missing.

---

## Adding a protocol

Three lines in `protocol_assistant/analysis/identify.py`:

```python
def _is_redis(sample: bytes) -> bool:
    return sample.startswith((b"*", b"+", b"-", b":", b"$"))

KNOWN_PROTOCOLS.append(("Redis", _is_redis))
```

Place the append in the right priority position — matchers are tried in
list order. Keep matchers cheap and structural: validate a byte layout, not
just a magic prefix. A permissive matcher ("starts with `GET `") will
misfire on random binary that happens to share the prefix; a structural one
(validate the QDCOUNT, the checksum, the record length) is much harder to
hit by accident.

After adding, restart the panel — the registry is read at import time.
No other changes are required: `classify()`, `group_by_protocol()`,
`analyze`'s grouping, and `sort` all pick up the new matcher.

---

## Project layout

```
protocol_assistant/
  main.py                  CLI + interactive panel
  reporting/
    report.py              Console output (grouped + single-protocol)
  analysis/
    identify.py            Protocol registry, matchers, classify/group
    differential.py        Common prefix/suffix, variable regions, pairwise diff
    entropy.py             Shannon entropy (per-message, per-offset)
    length_detection.py    Search for length fields
    byte_frequency.py      Per-sample byte frequency stats
  inference/
    schema_builder.py      Findings → JSON schema
  core/
    loader.py              Load samples from files, hex strings, hex text files
    sample_manager.py      Group and filter samples
```

---

## Known limitations

- **Not a pcap parser.** Use `tshark` or `scapy` to extract payloads first.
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
  to fool `_is_tls` will succeed. The intent is to sort captured traffic,
  not to prove a payload is not a given protocol.

---

## License

None specified — add one before distributing.
