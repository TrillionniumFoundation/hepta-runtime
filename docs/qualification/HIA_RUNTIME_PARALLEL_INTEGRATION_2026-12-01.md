# Runtime parallel qualification integration

This change normally joins the complete Shell, native partition and archive
owner work from PRs #270, #272 and #273 to the current runtime integration.
The parents are `696a448d234b44823f774de554b4806ecbc31239` and
`93133549c5c45f7c0a1e965b7eaa615a5fb1548a`. No Rust product source changes in
this merge.

## Behavior and source custody

The Shell gate retains every original check and uses the original dependency
barriers with two owned lanes. Native View and System work retains its complete
check inventory and uses the reviewed partition owner. Native partition jobs
return to their original 15-minute outer envelope; prepare and collector retain
their measured 20-minute source and transport envelopes.

There is one canonical archive writer. The archive owner uses pidfd and
subreaper custody to run that writer and verifies its complete process receipt.
Tar, streaming compression, exclusive copy and hashing, independent decompression,
and complete tar-member readback share one 120-second deadline. The wrapper
does not add another readback deadline. Failures retain all partial bytes and
reap owned descendants.

The archive member receipt now also records hard links, regular members, and
regular logical bytes from the same complete member listing. The owner pins the
complete current writer. The old diagnostic copier pin remains a distinct
historical source identity; a current copy is never labelled with that old hash.

The existing workflow source projection is extended with complete current
workflow bytes and a reversible mapping. Existing historical pins and earlier
relations are unchanged. The original eight archive methods are preserved
byte for byte. All five original parallel archive-control method ASTs are
unchanged, including full 3-GiB logical-byte readback, Unix member metadata,
socket omission refusal, truncated frames, and separate-session descendant
termination. Two additional controls bind the current writer and single
deadline.

## Executed controls

The machine-readable sibling receipt records exact test and log hashes. The
following commands ran against the candidate source with its recorded Git modes:

| Control file under `.github/scripts/` | Passed | Test seconds |
| --- | ---: | ---: |
| `test_hia_native_prepare.py` | 24 | 9.027 |
| `test_hia_native_prepare_transport.py` | 16 | 1.693 |
| `test_hia_native_archive.py` | 8 | 4.098 |
| `test_hia_native_archive_owner.py` | 7 | 55.222 |
| `test_hia_shell_gate.py` | 7 | 2.671 |
| `test_hia_native_partition.py` | 15 | 3.808 |

All 77 controls passed. Early local attempts that had incomplete materialized
inputs or private-tree file modes are retained in the evidence directory and
are not relabelled. The final inputs were read back against their complete Git
blob identities and modes before the successful source and schedule controls.

## Boundaries of the evidence

The predecessor's official complete Rust run `46704167925` passed 2,681
all-feature tests and 2,639 no-default-feature tests. Its native run
`46704167796` passed all 11 partitions and all eight original groups; the final
aggregate was still running when this review was recorded. These are predecessor
facts. They do not substitute for the new merge head's full qualification.

The separate predecessor push run `46704152960` retains its real bytes-reader
180-second failure. Its untouched evidence archive completed all five stages
in 21.144886042 seconds: 110,282 members, 1,409,363,465 compressed bytes, SHA-256
`44b55f6d9173f837bebc3d685e8e661aaec5283fd69d798e3dff296209fcebba`.
All 42 refusal controls and one independent relocation had completed; the
second independent relocation was still in its original reader when the
180-second bound expired. The successful archive preserves that failure.
No original recipe bound or refusal is removed here.
