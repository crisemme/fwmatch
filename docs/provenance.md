# Source provenance and historical results

The private original repository and its chronological records are preserved independently of this publication tree. v0.1.0 is the public release target. The original CLI identified itself as 0.5.0. The IC7300-ICAP-Port v1.0 build and artifact identity do not depend on either CLI version.

The snapshots below are original project code covered by the [MIT license](../LICENSE). The Ghidra Java scripts import the installed Ghidra APIs. No Ghidra code or jars are bundled. The ICAP reference classifier retains attribution to SQ6EMM as the subject of that analysis. It ships no SQ6EMM implementation or data.

| Public path | Origin and original SHA-256 | Adaptation |
| --- | --- | --- |
| `fwmatch.py` | Matcher revision `7480591faa457eea31a47015aaabcd7604784148`, implementation introduced in `e3b02658ce8b69ded6889a0cd58775ef405cbe8d`. `d8359e5669684f3260fc4bf96c217a91e1d7191735748ad4ed4788d96219ec4d` | License and public version, strict CLI regression, and independent source/destination overlap validation. Matching and resolution algorithms preserved. |
| `ghidra/FwSeed.java` | Same snapshot, Thumb seeding introduced in `2c503d4c8d0176ad66743a22ee6cbba9c9a7ccb5`. `cf6147813f54ddeebfd0e958f5a3f6e17221ad118dd1632faf47d0b8fe04341d` | License, explicit language guard and cancellation handling. |
| `ghidra/FwSigExport.java` | Same snapshot, exporter from `e3b02658ce8b69ded6889a0cd58775ef405cbe8d`. `0a099f3770342f2478ec2a51533de1701d76568c3c6913e4529ffcfed50e3505` | License, configurable literal range and explicit failure on invalid arguments or cancellation. Default feature generation preserved. |
| `corpus/build.sh` | Tracked builder from the matcher snapshot. `a8256f20daeef8a337a7408c86ecd6f964b1b5e067d3b950fe5cb76e61fca4f9` | Configurable local paths and analysis profile, stage completion checks and output protection. The redundant loose historical runner remains archived. |
| `examples/classify_refs.py` | Checkpoint 6 loose snapshot tracked by digest. `7e4e85017d03e7b187efb0aca019f56b9d13c84098b8b20cc5107d0ccfbdbf6c` | License notice only. The identical inventory copy remains archived. |

The synthetic example, tests, documentation and repository ignore rules are publication additions. The complementary `fndiff.py` and ICAP service-analysis producers remain in IC7300-ICAP-Port.

## Recorded matching evidence

The results below are query-level outcomes for stock **IC-705 E 1.41 → IC-7300 1.42**, analyzed as raw little-endian ARMv7. These are existing engineering records. The public tests use invented data.

| Truth/source checkpoint | Recorded outcome |
| --- | --- |
| Initial matcher and seven-row truth snapshot `e3b02658ce8b69ded6889a0cd58775ef405cbe8d` | 7/7 correct in the original Checkpoint 6 service investigation. |
| M2 handoff `ba25adf82abb435cebc3326626170b9151a1e502` | 14/14 correct with one training anchor. |
| Expanded pre-freeze truth snapshot `7480591faa457eea31a47015aaabcd7604784148`, evaluated in a later read-only audit | 15 correct, 0 wrong and 1 unresolved out of 16 with one training anchor. The unresolved case was the RTTY key handler. The historical CLI exited zero on this result. The public strict gate treats a miss as a failure. |

The last snapshot added two regression rows after the 14/14 record. The matcher implementation stayed the same. Reverse matching can give different results. No equivalent reverse aggregate is established by these records. The [ICAP semantic matching notes](https://github.com/crisemme/IC7300-ICAP-Port/blob/b57aebcff8a5d1623cb544751026a32c41c139ef/docs/tooling/firmware-semantic-matching.md) retain the project-specific research context.

A subsequent inspection of the same forward mapping found an incorrect function association occupying the expected RTTY destination. The historical regression counted the missed RTTY query and did not query the source of the incorrect pair. Inspecting both endpoints gave 15 true positives, 1 false positive and 1 false negative. Global mapping accuracy remains unknown. See [validation limitations and documented false positives](validation-limitations.md) for the audit scope and evidence.
