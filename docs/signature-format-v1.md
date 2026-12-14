# Signature format v1

A signature database is UTF-8 JSON Lines compressed using gzip. The first line is a header object. Each subsequent line describes one function. Use unique entry addresses and sorted instruction offsets. Use the same exporter revision, architecture profile and analysis settings on both sides so that instruction hashes are comparable.

| Header | Meaning |
| --- | --- |
| `format` | Integer `1`. The reader rejects other versions. |
| `program` | Display name for the input. |
| `sha256` | Input image SHA-256 if known. The Ghidra exporter records the value supplied by Ghidra. |
| `language` | Analysis language identifier. |
| `image_base` | Ghidra program image base metadata. For a raw import this can differ from the actual mapped base address. |
| `min`, `max` | Inclusive address bounds reported by the exporter. Use `min` and the function entries to check raw mappings. |

The matcher uses `format` and `program` directly and carries the rest of the header into the summary.

| Function key | Meaning |
| --- | --- |
| `e`, `n` | Entry address as a JSON integer and display name as a string. |
| `t` | ARM execution mode bit. `1` denotes Thumb and `0` denotes A32 or no Thumb context. |
| `o`, `h`, `m` | Parallel integer arrays for byte offsets relative to the entry, normalized instruction hashes and mnemonic hashes. The original exporter uses Java's signed 32-bit `String.hashCode()`, retaining register names and small scalars, and replacing address operands and scalars above `0xffff` with placeholders. These are comparison features. |
| `r` | Triples of zero-based instruction index, target address and reference kind. `C` call, `J` flow, `R` read, `W` write, `D` data and `P` a 32-bit value read from an LDR literal pool within the configured half-open address range. |
| `s` | Referenced string values, with the original exporter truncating each to 64 Java characters. |

The matcher performs exact, mnemonic, string, call-graph, call-position and n-gram passes, followed by alignment-based data voting. The `exact` method uses equality of normalized signatures. The `confidence` output field contains a heuristic score without probability calibration. Fuzzy matching is used during resolution. Instruction hashes can collide, and profile differences can change disassembly or features. Code-address resolution uses a four-byte tail estimate and does not model exact function boundaries for every Thumb instruction or discontiguous body.

## Training and held-out regression

Use separate tab-separated files with hex source address, hex destination address and optional evidence notes. Use manually checked function entry pairs as training seeds. Expected regression pairs may describe function, code or data addresses resolved by the CLI. Keep independent evidence for them and record the direction, corpus identity and matcher revision.

A held-out source endpoint must be absent from every training source column, and a held-out destination endpoint must be absent from every training destination column for that direction. Numerical equality across different images alone does not count as overlap. Avoid training or tuning on the held-out functions, including aliases and interior addresses of those functions. The CLI enforces exact address overlap on both sides. Researchers must check aliasing, function membership and historical separation themselves. For a reverse-direction experiment, explicitly reverse both tables and report that run separately.

`--truth` fails if any supplied expected pair is `WRONG` or `MISS`. The reports retain both counts. Unresolved ordinary `--resolve` queries are allowed. The regression checks only the supplied pairs. See [validation limitations and documented false positives](validation-limitations.md) for a case where an incorrect pair fell outside the regression queries.
