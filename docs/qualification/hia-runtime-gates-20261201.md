# Runtime gate repairs and remaining evidence

This record separates the observed results from the next source-transport
implementation. It does not declare the whole runtime, current public surface,
or whole native compiler qualified.

## Observed run at `040a176e52cc6480c9b118be6b5b181d418931ac`

The [native workflow run](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46624594293)
completed with these results:

| Gate | Observed result |
| --- | --- |
| Fresh cold, all native images and all six original source controls | Success; prepare job took 14 minutes 50 seconds within the original 15 minutes |
| `execution`, `storage`, `batch_planning`, `view_components`, `text`, `config`, `shell` | Complete native partitions and evidence uploads succeeded |
| `view` | All 20 checks passed; the job reached its 15-minute limit while uploading evidence |
| `system` | All 56 checks passed; the job reached its 15-minute limit while uploading evidence |
| `batch_effects`, `json` | The jobs reached their 15-minute limits during execution; complete success was not observed |
| Native collection, eight original recipe groups and final qualification | Skipped because the complete native matrix was not admitted |

The earlier session fixture failure is closed within the complete original
`view_components` partition in job `142571579174`, whose successful shard seal
is `e1b894124b9b882cdedf147da87200e29e1b0a6bdb48566e8e8898c5b03df3ec`.
The fixture repair binds the exact old and ready-worker-reap packer profiles to
their respective complete ELF identities. It preserves the module, frame,
complete corpus and original process budgets.

The prepare job's source controls ran all 127 tests, grouped as 22, 5, 64, 16,
8 and 12. The original complete cold owner passed and was reaped before the
source-control lane started. The lane took about 190 seconds while native image
construction continued. No source control, cold assertion or native image was
removed to make preparation fit.

Only ten seconds remained in the prepare job. Its success is an actual bounded
observation, not evidence of a comfortable performance margin.

## Repeated source materialization

Every native partition generated the same historical admission source again.
The observed materialization steps took 233–397 seconds per partition. The
`view` and `system` suites finished just before their job deadlines, leaving
insufficient time to retain their evidence. The `batch_effects` and `json`
materialization steps alone took about 396 and 395 seconds.

The current source-transport implementation addresses that duplicated work:

1. The producer still executes the original full materializer and all six
   original source controls. The 180-second cold budget and three-second cleanup
   budget remain unchanged.
2. After the cold owner is reaped and all six controls succeed, a separately
   owned packing process can overlap the remaining image construction. Its
   failure prevents success. Cancellation retains process ownership through
   cleanup.
3. Packing records every materialized file, its complete contents and ordinary
   permission bits, and every directory, including empty directories. Equal
   content is stored once in the transport archive. Receiving jobs create
   independent regular files, not hard links between equal inputs.
4. A seal is published only after complete preparation, all source controls,
   packing, terminal source checks and process cleanup succeed. It binds the
   current Git head, complete current input inventory, workflow invocation,
   original materializer receipt and exact native build seal.
5. Each consumer admits the workflow-produced seal, checks its current complete
   source inventory, reconstructs every declared byte and mode, and executes the
   unchanged materialized-source verifier before any original native or Rust
   pipeline proceeds.

Archive entry traversal, symbolic-link entries, extra or missing content,
source drift during reads, special permission bits, duplicate JSON fields,
different invocations and different native builds are refused. The transport
does not accept a historical execution result as a current execution result.
The source-only receipts keep current-product and current-workflow qualification
claims false.

The eleven native partitions, eight original groups, individual suite
deadlines, original artifact paths and complete artifact contents are retained.
The producer and native partitions retain 15-minute job limits; the original
groups retain 45 minutes and final collection retains 60 minutes. Outer archive
compression is reduced to spend less CPU on evidence upload, without changing
the files that are retained.

The new transport has local filesystem, invocation, cancellation and failure
controls. The `040a176e` results above do not qualify the new orchestration;
the separate execution below records the new source's actual result.

## Source transport run at `5816391b`

The [new native workflow](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46636846062)
runs commit `5816391b2cbc133296eb1a8016a056bd355fc6c8`. Its fresh preparation,
all eleven complete native partitions, and the native aggregate passed. The
original six source-control groups and complete cold-owner barrier were retained.

Preparation took 662 seconds within the original 900-second job limit. Each
native consumer spent 18–32 seconds reconstructing and independently verifying
the complete prepared source, following a 1–4 second artifact download. These
are observed setup costs; they do not establish identical runner performance
for unrelated test stages. The `system` job took 892 seconds, leaving only eight
seconds before its existing limit. That narrow margin remains a performance
concern even though its tests and complete artifact upload succeeded.

The native aggregate admitted all eleven partition seals. As of the recorded
2026-12-01 12:26 UTC observation, the complete original `services` recipe group
also passed; seven original groups were still running. Final qualification was
not yet observed. This is not a whole-workflow success declaration.

The original prepared-source receipt distinguished the retained original pair
from the frozen product pair, but its `current_product_source_commit` field
always named the candidate integration commit. The follow-up schema records
the commit of the pair actually selected, and separately records the candidate
relation commit. Complete byte, mode, inverse, forward and fixed-map checks are
unchanged. Both source-pair tests and all 33 preparation/transport controls pass.

## Frozen product source relation

The frozen integration commit
`544f9b8fbea31129151d8503cb3d91e8b0d7ee75` changed two files that the old
historical materializer admits as fixed current inputs:
`src/mcp/runtime/jobs.rs` and `src/mcp/server.rs`.

The added product relation maps those two exact complete files back to their
`6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62` admission inputs in the same source
copy already used for workflow mapping. Count-bound forward and inverse edits
must reproduce both complete file identities and their modes. Mixed or unknown
pairs fail. The complete relation document itself has a fixed reader-side
identity, so changing a product and its self-described map together cannot
misattribute unknown bytes to the frozen Git commit.

This is an explicit historical input relationship. It does not qualify the
changed production behavior. Later helper or server changes require their own
explicit source freeze and independent product tests. They are not implicitly
included in the `544f9b8f` relation.

## Separate whole-native cold blocker

The runtime preparation result above must not be confused with the separate
whole-native cold replay pinned to Hepta source
`5622dafbcfa10ad0c6f99214994ee7dcf71523e0` and distribution
`10d5d035788cf61cad9db5cb83063d4d0e777fa7`.

That exact retained source and toolchain were replayed in an independent ROG
directory. All ten original trace controls passed. The native cold owner then
reached the unchanged 180-second deadline: observed qualification time was
180.000018920 seconds, followed by 0.018210031 seconds of cleanup, with the
original owner reaped and `ECHILD` observed. The outer observer did not time
out. No final cold success receipt was produced.

The retained progress contained 43 phase archives from the 60-phase catalog,
covering 424,653 of 479,882 catalog nodes. These counts describe progress; they
do not constitute acceptance of the remaining nodes or the complete cold gate.
The frozen master already runs up to two qualification phases and one archive
process concurrently. This failure cannot be accurately described as simply
missing parallel execution.

The live manifest request also recovered once without a timeout-budget change,
but its earlier outer request latency has not been attributed to a demonstrated
root cause. A recovered request is not a completed latency repair.

## Separate shell-process fixture repair

The same source's dedicated shell-process workflow reached a real original-Rust
comparison failure: `all_overlong_path_fresh_errno_zero` observed errno 11 while
its existing contract required zero. The explicit fixture input and bounded
validation are recorded in
[the shell errno repair record](hia-shell-errno-fixture-repair-20261201.md).
That failure is distinct from native image qualification and the original
whole-compiler cold timeout above.
