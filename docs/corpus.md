# Generate a local signature corpus

The optional integration was prepared for Ghidra 12.2 and Java 25.0.5.1 on Linux. It uses Bash, core utilities and Ghidra's `analyzeHeadless`. Start with raw binaries you are authorized to analyze and place the inputs, project and signature outputs outside the source checkout. The builder does not unpack vendor containers. For the historical IC-7300 input, see the [stock extraction procedure](https://github.com/crisemme/IC7300-ICAP-Port/blob/b57aebcff8a5d1623cb544751026a32c41c139ef/docs/validation/release-identity.md) and the [pinned Homebrew extraction example](https://github.com/crisemme/IC7300-ICAP-Port/blob/b57aebcff8a5d1623cb544751026a32c41c139ef/tools/verification/E2B_README.md#checkpoint-0-stock-container-verification).

```sh
export GHIDRA_HEADLESS=/absolute/path/to/ghidra/support/analyzeHeadless
export FWMATCH_PROJDIR=/absolute/path/to/local/projects
export FWMATCH_OUT=/absolute/path/to/local/signatures
export FWMATCH_PROJ=firmware_comparison
export FWMATCH_LANGUAGE=ARM:LE:32:v7
export FWMATCH_BASE=0x20005000
bash corpus/build.sh all /absolute/input/a.bin /absolute/input/b.bin
python3 fwmatch.py "$FWMATCH_OUT/a.jsonl.gz" "$FWMATCH_OUT/b.jsonl.gz" -o ./scratch
```

`all` imports and analyzes, runs `FwSeed.java`, then exports with `FwSigExport.java`. You can also use `import`, `seed` (seed and export) or `export` against the same project and program filenames. Use distinct basenames and a fresh project for new imports. The builder propagates subprocess failures, checks for stage completion and refuses to replace signature outputs. For images with different load addresses, invoke the builder separately with the correct base for each image. The defaults reproduce the historical ARM profile and base.

| Setting | Default and use |
| --- | --- |
| `FWMATCH_LANGUAGE`, `FWMATCH_BASE` | Ghidra language ID and raw mapping address. |
| `FWMATCH_SEED` | `arm` for the original A32 prologue and Thumb pointer heuristics. Use `none` to skip this step in `all`. `FwSeed.java` requires `ARM:LE:32:v7`. |
| `FWMATCH_LITERAL_LOW`, `FWMATCH_LITERAL_HIGH` | Half-open range for `P` references, default `0x20000000` to `0x30000000`. Set both to zero to disable the heuristic. |
| `FWMATCH_TIMEOUT`, `FWMATCH_JOBS`, `GHIDRA_MAXMEM` | Default import analysis timeout 7200 seconds, two workers and 3 GB heap. |

Inspect the analysis messages and exported entry set before comparing real images. A stage can complete with limited analysis coverage. Generic export with seeding disabled allows experimentation with other languages. Matching and alignment were validated primarily on related little-endian 32-bit ARMv7 firmware. See [validation limitations and documented false positives](validation-limitations.md).

## Historical reference classifier

`examples/classify_refs.py` is the project-authored IC-705→IC-7300 research consumer of `resolve.tsv`. It retains the historical ICAP service and address categories. Use locally generated `ext_by_root.tsv` from the [service-map tools](https://github.com/crisemme/IC7300-ICAP-Port/tree/b57aebcff8a5d1623cb544751026a32c41c139ef/tools/firmware-analysis/ghidra), optional `shared_state.tsv` from that analysis and optional manual overrides.

```sh
python3 examples/classify_refs.py /absolute/local/service-tables \
  /absolute/local/matches/resolve.tsv /absolute/local/classified
```

The required input columns are `target`, `kind`, `roots` and the matcher's `a_addr`, `b_addr`, `method`, `confidence`. The optional shared-state table uses `level` and `producer`. The outputs are `matrix.tsv` and `services.tsv`. Keep real service maps, overrides and generated outputs local. The classifier can run independently from the exporter and is exercised on invented TSV data by the test suite.
