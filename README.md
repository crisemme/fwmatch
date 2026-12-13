# fwmatch

**Firmware Semantic Matching and Cross-Version Address Resolution**

fwmatch is a lightweight firmware analysis toolkit designed to identify semantic correspondences between related firmware images, even when function addresses and instruction layouts differ.

Originally developed during the [IC7300-ICAP-Port](https://github.com/crisemme/IC7300-ICAP-Port) research project, it contributed to the successful porting of the ICAP application framework to the Icom IC-7300.

## Features

- Semantic function matching across firmware images.
- Instruction alignment and code-offset resolution.
- Data-address correspondence through voting.
- Heuristic confidence scoring.
- Seed-assisted matching.
- Independent held-out regression testing.
- Strict failure reporting for incorrect or unresolved expected matches.
- Optional Ghidra integration for signature extraction.

The matching engine uses only the Python standard library. Given two signature files, it requires no Ghidra, compiler, emulator or physical hardware.

## Architecture

```text
Firmware A          Firmware B
    |                   |
    v                   v
Signature export    Signature export
    |                   |
    +--------+----------+
             |
          fwmatch
             |
    +--------+----------+
    |        |          |
 Functions  Data    Address
 matches    mapping resolution
```

## Real-world application

fwmatch was used during the IC-705 to IC-7300 firmware porting research.

A recorded IC-705 1.41E to IC-7300 1.42 analysis produced:

- 4,450 candidate function pairs.
- 8,845 data-address mappings.
- 14/14 correct held-out reference matches.

A subsequent audit using an expanded held-out set recorded:

- 15 correct matches.
- 0 incorrect matches.
- 1 unresolved match.

These results describe specific historical matcher revisions and corpora, not a universal accuracy benchmark.

See [historical results and source provenance](docs/provenance.md).

## Quick start

Requirements: Python 3.13 (validated environment).

```sh
python3 examples/synthetic.py scratch

python3 fwmatch.py scratch/a.jsonl.gz scratch/b.jsonl.gz \
  -o scratch/results --seed scratch/training.tsv \
  --truth scratch/held-out.tsv --resolve scratch/queries.txt

python3 -B -m unittest discover -s tests -v
```

| Output | Description |
|---|---|
| `functions.tsv` | Candidate function correspondences |
| `data.tsv` | Voted data-address mappings |
| `resolve.tsv` | Requested address translations |
| `truth.tsv` | Regression outcomes |
| `summary.json` | Execution and regression summary |

With `--truth`, incorrect or unresolved expected matches produce exit status 2.

## Supported architectures

The initial release targets little-endian 32-bit ARMv7, with A32 and Thumb represented in the historical research corpus.

Other architectures have not yet been validated.

Matching results are heuristic and require independent verification before establishing ABI or behavioral compatibility.

## Documentation

- [Signature format v1 and held-out policy](docs/signature-format-v1.md)
- [Ghidra signature extraction and corpus generation](docs/corpus.md)
- [Historical results and source provenance](docs/provenance.md)
- [Historical ICAP reference classifier](docs/corpus.md#historical-reference-classifier)

Vendor firmware and private research corpora are not included. Generate signatures locally from your own inputs and review generated data before sharing.

## License

MIT — [LICENSE](LICENSE)

Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
