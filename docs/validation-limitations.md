# Validation limitations and documented false positives

## Scope and applicable release

The audit examined public fwmatch v0.1.0 at commit `72e9340` using stock IC-705 E 1.41 as the source and stock IC-7300 1.42 as the target. Matching ran on signatures extracted from the original little-endian ARM firmware. The historical matcher checkout at `7480591` and the public release have distinct Git histories. With the same corpus, training seed, held-out set and address queries, a local comparison produced byte-for-byte identical `functions.tsv`, `data.tsv`, `resolve.tsv` and `truth.tsv`. The public CLI returned exit status 2 for the unresolved expected match, while the historical CLI returned 0.

Verification was performed locally on the original firmware images. The public repository provides the matcher and synthetic examples. Reproducing the full historical experiment requires the original inputs and the private research corpus. See [source provenance and historical results](provenance.md).

## Matching model and heuristic limitations

v0.1.0 uses normalized instruction hashes, mnemonics, strings and call relationships to infer candidate correspondences. The matching passes use reduced representations of the original instructions. Small scalar operands and register names can survive normalization, while address operands and large scalars are replaced by placeholders. Even identical features can hide differences in arguments, referenced data, control flow and side effects.

The `gram` pass uses shared mnemonic n-grams to shortlist candidates and then compares their normalized instruction sequences. A candidate can be missed before full scoring. The matcher commits pairs in a sequence of heuristic passes with greedy endpoint assignment, so the resulting map has no guarantee of global optimality. Scores describe the evidence used by each heuristic and are uncalibrated. See [signature format v1](signature-format-v1.md) for the exported features and held-out policy.

## Documented RTTY false positive

The release emitted `0x2003d048 → 0x20031890` in `functions.tsv` using `gram`. The raw similarity was approximately `0.744` and the reported heuristic score was `0.633`. The verified RTTY key handler correspondence was `0x20080c28 → 0x20031890`, which fwmatch left unresolved.

### Independent verification

The audit checked the hashes of the original firmware inputs against the signature headers, read the stock command dispatch tables to identify the handlers and inspected the ARM disassembly to verify the arguments used when forwarding the message. The dispatch table and the message arguments together distinguish the RTTY handlers from the other IC-705 command handler.

| Firmware | Command ID | Handler address | Message ID | r3 |
| --- | --- | --- | --- | --- |
| IC-705 E 1.41 | `0x67` | `0x20080c28` | 37 | 2 |
| IC-705 E 1.41 | `0xd2` | `0x2003d048` | 37 | 0 |
| IC-7300 1.42 | `0x49` | `0x20031890` | 37 | 2 |

The two verified RTTY handlers both pass message 37 with `r3 = 2`. The incorrectly matched source passes the same message identifier with `r3 = 0` in a different command path. The similarity score describes syntactic resemblance. The dispatch entries and disassembly establish which handlers correspond for RTTY. The ICAP port used the independently verified IC-7300 address based on the stock RTTY dispatch entry.

### Greedy endpoint occupation

```text
IC-705 E 1.41                               IC-7300 1.42
0x2003d048 (command 0xd2) -- emitted FP -->  0x20031890 (occupied)
0x20080c28 (RTTY) ... verified pair ......>  0x20031890 (same endpoint)
             |
             +-- v0.1.0 query unresolved (FN)
```

Once `gram` assigned the target to `0x2003d048`, the one-to-one function map could no longer assign it to the correct source. The targeted control that suppressed the incorrect pair still left the RTTY query unresolved. The verified pair had 42 and 20 instructions, which places its raw sequence similarity at most at `40/62 ≈ 0.645`, below the `0.70` threshold used by `gram` and the query-time fuzzy fallback. The audit established the incorrect greedy assignment and its occupation of the endpoint. The specific contribution of normalization to the false positive remains undetermined.

## Downstream function and data associations

Call relationships and aligned call sites can use earlier pairs as evidence for later function associations. In the control run that suppressed the incorrect RTTY pair, two other function pairs disappeared and seven exported data rows changed. The other function pairs still require independent verification.

The incorrect RTTY pair itself contributed seven elementary data votes through aligned references. Multiple votes can support a single address pair, and a vote can agree with a correct destination. These seven contributions measure how the false pair influenced voting. They do not establish seven incorrect data mappings.

The examined v0.1.0 run exported 146 source data addresses with tied winning vote counts. The implementation exports one winner even when multiple targets share the highest count. Ties show ambiguity in the voting evidence. Confirming a false positive requires independent evidence about the correspondence.

## Query-level and endpoint-aware evaluation

The expanded held-out set contains 16 independently verified expected pairs, with training endpoints excluded on both sides. The historical query-level evaluation calls the resolver for each listed source and compares its response with the expected destination. A correct answer counts as a true positive (TP), a wrong answer counts as a false positive (FP), and each expected pair the resolver fails to return counts as a false negative (FN). The RTTY source produced a miss. The source of the incorrect pair was outside the query set.

The supplementary evaluation inspects the expected source and target endpoints of the same IC-705 to IC-7300 run. It considers the deduplicated pairs reported in the function map and the responses to address and held-out queries. This bidirectional endpoint inspection uses the original output, with no second matcher execution in the reverse direction. Under the applicable one-to-one function mapping assumption, a different source occupying the expected target can count as a false positive. In this case, the handler evidence independently confirms the wrong occupation. Collisions involving data or other non-injective outputs require independent evidence before they can be classified as errors.

| Evaluation scope | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical query-level regression | 15 | 0 | 1 | 100% | 93.75% |
| Supplementary endpoint-aware evaluation | 15 | 1 | 1 | 93.75% | 93.75% |

Precision divides TP by TP plus FP. Recall divides TP by TP plus FN. The endpoint-aware result adds the incorrect target occupation while keeping the original expected set and its unresolved RTTY pair.

## Additional verified address-resolution failure

For command 0, fwmatch resolved IC-705 address `0x2007d2e8` to IC-7300 address `0x2002da14` with method `code/gram`. The stock dispatch tables and disassembly independently verified `0x2002ed94` as the corresponding IC-7300 address. Both verified handlers return zero. The incorrect destination contains a branch. The ICAP port used the independently verified `0x2002ed94`.

This error arose in approximate internal address resolution. The resolver treated a gap in an exported function body as part of the function's address interval, transferred a delta from the preceding aligned instruction and returned the code result ahead of the correct data-vote candidate. The RTTY error arose during function-pair assignment.

The incorrect command 0 pair was outside both sets of held-out endpoints. Including it as a separate verified negative gives an extended diagnostic precision of **15/17, approximately 88.24%**, while leaving the held-out results intact.

## Limits of the available ground truth

The reference pairs were selected during the porting project, and the additional negative cases came from targeted investigations. The extended diagnostic precision is not an unbiased statistical estimate of global precision. The global accuracy of the generated mapping remains unknown. Unlabelled associations stay unclassified. Validation on these related ARM images establishes evidence for this corpus only.

## Recommended independent validation

- Verify function entries against command dispatch tables, known call sites or other evidence independent of the matcher. Inspect the original disassembly for argument values, execution mode, calling convention and side effects.
- Check both endpoints in the generated function map and examine conflicting associations. For an unresolved query, look for the expected function independently.
- Verify internal addresses at the instruction or data-reference level. Check the actual function ranges, instruction boundaries, control flow, literal values and destination references.
- Treat data votes as supporting evidence. Inspect ties, competing votes and the underlying references before relying on a data address.
- Keep training anchors separate from held-out reference endpoints. Report query results and independently verified mapping errors with their evaluation scope.
- Verify any correspondence used for firmware modification, binary patching, hook installation, ABI assumptions or automated downstream processing.
