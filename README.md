# protocol_assistant

Infer the internal structure of binary protocol messages from a handful of
captured payloads. Point it at 3+ samples and it will tell you:

- which protocols the samples look like (HTTP, TLS, SSH, DNS, ICMP, …)
- where the common prefix ends and the variable region begins
- candidate length fields (offset, width, endianness, mode)
- how much entropy each byte position carries
- an inferred JSON schema for the message layout

Works on payloads in hex form or binary, and on single-protocol or mixed
captures — mixed input is grouped automatically.

---

## Install

```sh
pip install -e .
```

No runtime dependencies beyond the standard library. If you don't want to
install, run it directly:

```sh
python3 protocol_assistant/main.py
```

(Do **not** run with `sudo`. If you hit a permissions error reading a
capture or sample file, `chmod 644` the file instead.)

---

## Quick start

Running with no arguments opens the **interactive command panel**:

```sh
python3 protocol_assistant/main.py
```

Preload samples with `--samples` (a file, a directory, or a shell glob;
repeatable):

```sh
python3 protocol_assistant/main.py --samples dns_samples/
python3 protocol_assistant/main.py --samples "captures/*.bin"
```

Inside the panel:

```
dns> help
commands:
  load <path-or-glob>      load sample files (dirs and shell globs work)
  load --hex <hex> ...     load raw hex strings
  load --hexfile <path>    load a text file with one hex string per line
  list                     show loaded samples (with protocol per row)
  group                    summarize samples per detected protocol
  sort                     reorder loaded samples by (protocol, length)
  clear                    drop all loaded samples
  analyze                  structural report, grouped by protocol
  schema [<protocol>]      JSON schema (needs 3+ samples of ONE protocol)
  help                     show this message
  exit, quit, q            leave the panel

dns> load --hexfile dns_payloads.txt
  loaded 27 hex sample(s) from dns_payloads.txt.
dns> group
  Protocol            Samples  Sizes
  ----------------    -------  -----
  DNS                      27  23, 29, 45, 52, 74, 96

dns> analyze
[+] Protocol: DNS
[+] Samples loaded: 27
...
dns> exit
```

---

## Where do samples come from?

The tool expects **bare protocol payloads**, one message per sample. It does
**not** parse pcap/pcapng directly — extract payloads first. `tshark` does
this transparently for both formats.

### DNS (UDP)

```sh
tshark -r capture.pcap -Y "dns && udp" -T fields -e udp.payload > dns.txt
```

### HTTP requests (plaintext only, not HTTPS)

```sh
tshark -r capture.pcap -Y "http.request" -T fields -e tcp.payload > http.txt
```

### TLS handshakes

```sh
tshark -r capture.pcap -Y "tls.handshake.type == 1" \
       -T fields -e tcp.payload > tls_clienthello.txt
```

### SSH banners

```sh
tshark -r capture.pcap -Y "tcp.port == 22 && tcp.len > 0" \
       -T fields -e tcp.payload > ssh.txt
```

### Mixed capture — one file with every protocol

```sh
tshark -r capture.pcap -Y "tcp.len > 0 || udp.len > 0" \
       -T fields -e tcp.payload -e udp.payload > mixed.txt
```

Blank lines are ignored by `load --hexfile`, so the mixed output works
directly. `group` will then tell you what's inside.

### Binary files

If you already have one payload per file (e.g. converted from hex):

```sh
mkdir -p dns_bin
i=0
while read -r h; do
    [ -z "$h" ] && continue
    printf '%s' "$h" | xxd -r -p > "dns_bin/pkt_$(printf '%03d' $i).bin"
    i=$((i+1))
done < dns.txt

python3 protocol_assistant/main.py --samples dns_bin/
```

### Inline hex

For one or two samples, type them directly:

```
dns> load --hex abcd01000001000000000000016103636f6d0000010001 \
           abcd01000001000000000000076578616d706c6503636f6d0000010001
```

---

## One-shot commands

If you just want a single command and exit:

```sh
protocol_assistant analyze samples/*.bin       # grouped structural report
protocol_assistant schema  samples/*.bin       # JSON schema (one protocol only)
```

Both accept `--hex` for inline samples and `--samples` for the panel:

```sh
protocol_assistant analyze --hex "abcd0100..." --hex "abcd0100..."
protocol_assistant --samples "captures/*.bin"  # drops into panel preloaded
```

**Sample requirements:**

| Command    | Needs       | Notes                                            |
|------------|-------------|--------------------------------------------------|
| `analyze`  | ≥ 2 samples | Grouped automatically when protocols mix         |
| `schema`   | ≥ 3 samples | Must all be **one** protocol — mixed input exits |

---

## Supported protocols

The matcher registry is in `analysis/identify.py`. Each protocol has a
structural matcher (byte-layout validation), not a simple magic-byte check.

| Name              | What it matches                                        |
|-------------------|--------------------------------------------------------|
| `HTTP`            | Requests (`GET `, `POST `, …) and responses (`HTTP/`)  |
| `TLS ClientHello` | TLS record, handshake type 0x01                        |
| `TLS ServerHello` | TLS record, handshake type 0x02                        |
| `TLS`             | Any TLS record (content type 0x14–0x17, major 0x03)    |
| `SSH`             | Version banner starting `SSH-`                         |
| `DNS`             | 12-byte header + one parsable question section         |
| `ICMP Echo`       | Echo request (type 8) / reply (type 0), checksum valid |
| `Unknown`         | Everything else                                        |

**Registry order is priority.** Specific matchers (`TLS ClientHello`) must
come before generic ones (`TLS`); the first match wins.

### Adding a matcher

Two lines in `analysis/identify.py`:

```python
def _is_mytlv(sample: bytes) -> bool:
    return sample.startswith(b"\xCA\xFE") and len(sample) >= 4

KNOWN_PROTOCOLS.append(("MyTLV", _is_mytlv))
```

Keep matchers cheap. Prefer structural checks (parse a header, validate a
checksum, confirm a length field) over raw prefix matching — otherwise
random binary that starts with the same bytes gets mislabeled.

---

## Reading the report

### Header

```
[+] Protocol: DNS
[+] Samples loaded: 27
[+] Sizes: [23, 29, 45, 52, 74, 96]
[+] Detected protocol: DNS (27/27 samples matched)
```

`hits/total` shows how many samples the matcher fired on. `< 100%` means
your input contains outliers or a different protocol.

### Variable regions

```
[+] Variable regions: ['0-1', '4-5', '12-…']
```

Contiguous offsets where samples disagree. Constant regions are the fixed
header; variable regions are what you need to model.

### Length fields

```
[+] Candidate length field: offsets 2-3
    (big uint16, mode=total, confidence 1.00)
```

Every field hypothesis that explains **all** samples. `confidence 1.00`
means every sample's field value equals its own (target). `mode=total` →
the field equals `len(sample)`. `mode=remaining` → the field equals
`len(sample) - offset - width` (a length-prefix before a variable tail).

### Entropy

```
[+] Per-offset entropy:
    offset  0: 0.00
    offset  1: 0.00
    offset 12: 1.58
```

Per-byte-position Shannon entropy across samples. Rule of thumb:

- `0.00` → constant byte (magic, header field, fixed counter)
- `~1.00` → varies slightly (small integers, length bytes, single chars)
- `~8.00` → looks random (payload, nonce, compressed data)

### Grouped analysis

When input contains multiple protocols, `analyze` prints a summary first:

```
[+] Loaded 27 samples across 3 group(s)
  Protocol            Samples  Sizes
  ----------------    -------  -----
  HTTP                     12  312, 340, 372, …
  DNS                      10  23, 29, 45, …
  TLS ClientHello           5  517, 583, 612
```

Then a per-group report. `schema <protocol>` extracts the schema for one
group without touching the others.

---

## Limitations

- **No pcap parsing.** Extract payloads with `tshark` first (see above).
  One payload per sample; UDP/IP/TCP framing must be stripped.
- **Encrypted traffic stays opaque.** HTTPS shows up as `TLS`, not `HTTP`.
  You need `SSLKEYLOGFILE` to see plaintext.
- **Header-only TLS.** The matcher validates record + handshake type; the
  contents of the ClientHello extensions are not parsed.
- **DNS: question section only.** The header + question are validated. If
  the answers section is compressed or truncated, that's not detected —
  only the question has to parse.
- **Schema inference is basic.** It emits `prefix`, `length`, and `payload`
  fields. It does not infer typed fields (enums, nested structures, TLV
  trees).
- **Samples should be homogeneous.** Structural inference is meaningful
  only when samples are "the same kind of message". Mixing queries and
  responses, or different message types, gives a variable region that
  covers almost everything — still useful as a starting point, but do
  your own filtering too.

---

## Project layout

```
protocol_assistant/
  main.py                  CLI entry point (panel + subcommands)
  reporting/report.py      Human-readable console output
  analysis/
    differential.py        Common prefix/suffix, variable regions, diffs
    entropy.py             Shannon entropy (per-message and per-offset)
    identify.py            Protocol registry + matchers
    length_detection.py    Search for length fields
    byte_frequency.py      Per-sample byte frequency stats
  inference/
    schema_builder.py      Findings → JSON schema
  core/
    loader.py              Load samples from files or hex strings
    sample_manager.py      Group and filter samples
```

No project ever needs more than this for exploratory protocol analysis.
Everything else — TLV parsers, state machines, field type inference — is
protocol-specific and belongs in its own tool.
