# fwmatch

**Firmware Semantic Matching and Cross-Version Address Resolution**

fwmatch is a lightweight, heuristic-based firmware analysis toolkit designed to identify candidate function and address correspondences between related firmware images, even when function addresses and instruction layouts differ.

fwmatch assists reverse engineering but does not establish semantic equivalence, ABI compatibility or behavioral identity between functions.

Originally developed during the [IC7300-ICAP-Port](https://github.com/crisemme/IC7300-ICAP-Port) research project, it contributed to the successful porting of the ICAP application framework to the Icom IC-7300.

## Features

- Heuristic function matching across related firmware images.
- Instruction alignment and code-offset resolution.
- Candidate data-address correspondence through voting.
- Heuristic correspondence scoring.
- Seed-assisted matching.
- Independent held-out regression testing.
- Strict failure reporting when an explicitly supplied expected match is incorrect or unresolved.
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

A recorded IC-705 E 1.41 to IC-7300 1.42 analysis produced the following historical results.

- 4,450 candidate function pairs.
- 8,845 data-address mappings.
- 14/14 correct held-out reference matches.

The subsequent expanded held-out regression reported these query-level results.

- 15 correct query responses.
- 0 incorrect query responses.
- 1 unresolved query.

A subsequent audit of the complete mapping found an incorrect association occupying the expected destination of the unresolved RTTY query.

| Evaluation scope | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical query-level regression | 15 | 0 | 1 | 100% | 93.75% |
| Supplementary endpoint-aware evaluation | 15 | 1 | 1 | 93.75% | 93.75% |

Neither evaluation establishes global mapping accuracy.

See [historical results and source provenance](docs/provenance.md) and [validation limitations and documented false positives](docs/validation-limitations.md).

## Limitations and Known Failure Modes

fwmatch produces heuristic candidate correspondences. Its results must not be interpreted as proof of functional equivalence.

- **Structural similarity is not functional equivalence.** Similar instruction sequences may implement different operations, use different arguments or produce different side effects.
- **Scores are not probabilities.** Reported heuristic scores are not calibrated probabilities of correctness.
- **Greedy endpoint assignment can produce incorrect associations.** An incorrect match may occupy a target endpoint and prevent the correct correspondence from being established.
- **Errors may propagate.** Incorrect function matches can influence subsequent contextual associations and inferred data-address mappings.
- **Internal address resolution is approximate.** A correct function-level correspondence does not guarantee correct resolution of every instruction or data reference within that function.
- **Unresolved does not mean absent.** Failure to establish a correspondence does not prove that the corresponding function is missing from the target binary.
- **Regression success does not establish global accuracy.** The correctness of associations outside the verified reference set remains unknown.
- **Generalization is not established.** Validation has primarily focused on related ARM firmware images.

### Documented real-world false positive

During a subsequent audit of fwmatch v0.1.0, a false positive was confirmed in the IC-705 E 1.41 to IC-7300 1.42 firmware mapping.

| Source function (IC-705) | Target function (IC-7300) | Outcome |
| --- | --- | --- |
| `0x2003d048` | `0x20031890` | Incorrect association emitted by fwmatch |
| `0x20080c28` | `0x20031890` | Independently verified correct RTTY correspondence, unresolved by fwmatch |

The incorrect association was produced by the `gram` heuristic, with a raw similarity of approximately `0.744` and a reported heuristic score of `0.633`.

Independent examination of the original firmware command dispatch tables and ARM disassembly established that the incorrectly matched source function implements a different command handler.

The verified RTTY handlers pass message identifier 37 with `r3 = 2`, whereas the incorrectly matched source passes the same message identifier with `r3 = 0`.

The incorrect association occupied the target endpoint and made it unavailable to the correct source in that run. The correct RTTY correspondence also remained unresolved in a control run that suppressed the incorrect association.

The audit found two distinct errors.

- A false positive. fwmatch emitted an incorrect correspondence.
- A false negative. fwmatch left the correct correspondence unresolved.

The original regression detected the unresolved expected correspondence but did not count the incorrect association because its source address was outside the held-out query set.

The case illustrates why successful regression queries do not establish the correctness of the complete generated mapping.

### Recommended usage

Use fwmatch to prioritize candidate functions, accelerate firmware investigation and reduce manual reverse engineering effort.

Independently verify relevant correspondences before relying on them for firmware modification, binary patching, hook installation, ABI assumptions or automated downstream processing.

**Treat fwmatch output as evidence to investigate, not as ground truth.**

See [Validation limitations and documented false positives](docs/validation-limitations.md) for additional technical details.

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

With `--truth`, incorrect or unresolved expected matches produce exit status 2. This check covers only the supplied expected pairs.

## Supported architectures

The initial release targets little-endian 32-bit ARMv7, with A32 and Thumb represented in the historical research corpus.

Other architectures have not yet been validated.

Matching results are heuristic and require independent verification before establishing ABI or behavioral compatibility.

## Documentation

- [Signature format v1 and held-out policy](docs/signature-format-v1.md)
- [Ghidra signature extraction and corpus generation](docs/corpus.md)
- [Historical results and source provenance](docs/provenance.md)
- [Validation limitations and documented false positives](docs/validation-limitations.md)
- [Historical ICAP reference classifier](docs/corpus.md#historical-reference-classifier)

Vendor firmware and private research corpora are not included. Generate signatures locally from your own inputs and review generated data before sharing.

## License

MIT — [LICENSE](LICENSE)

Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
