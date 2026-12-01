# Focused Shell gate scheduling and cancellation

The focused Shell workflow keeps its original 20 minute job deadline. On
`34f8cce5a82147b6eb8ae8c8d50c4d01873c59a9`, job `142641313152`
was cancelled at that deadline without a complete focused result. The earlier
frozen run at `5816391b2cbc133296eb1a8016a056bd355fc6c8` retained actual
per-check timing: the fresh original Rust build took 89.967 seconds and the
independent outcome corpus took 105.957 seconds. All nine native component
builds together took about 23.5 seconds. That earlier run failed at its original
errno comparison; its failure remains unchanged.

## Scheduling boundary

The current scheduler uses one background lane. It starts the unchanged full
original Rust build after source/tool admission, then executes the complete
outcome native suite after its own manifest has been admitted. The coordinator
keeps the original native construction order and all other checks. At most two
top-level check processes run concurrently. The original process comparison
still uses two case workers, and all case counts, original tests, individual
deadlines and final readers remain unchanged.

The two background checks use separate output roots, fixed phases and private
execution receipts. Only the coordinator writes the full report. It collects
each check at its original dependency boundary and retains failures before
propagating them. Every submitted check is drained on ordinary failure. No
reader, comparison or fixture retirement runs concurrently with a writer of
the same corpus. The final complete source closure includes the new scheduler.

## Cancellation and evidence

The workflow launches the focused qualifier through a Linux subreaper using
the existing pidfd process owner. It records the actual executing launcher,
owner and qualification source bytes before and after execution. SIGINT or
SIGTERM triggers the existing three-second cleanup allowance. Separate child
sessions remain owned. A zero exit with live descendants is rejected; observed
process failures or incomplete cleanup never become successful qualification.

Progress records expose the actual check start, original timeout, completion,
elapsed time and stream sizes. The complete qualifier stdout/stderr and owner
receipt are retained in a separate artifact, preserving the existing success
and failure artifact roots. Both failed and
cancelled workflows attempt to retain diagnostics, including partial archives.
The diagnostic helper comes from the checked-out current source even when an
earlier cancellation prevented historical materialization. Artifact compression
uses level one without changing any retained path or bytes.

The workflow inverse continues to map the exact current workflow bytes to the
same historical admission input. Its old complete hash is unchanged. This
relation qualifies neither current orchestration behavior nor current product
replacement; the current workflow needs its own successful full execution.

## Validation at implementation time

Seven real-process controls passed: actual overlap and phase separation,
background failure retention, successful and failed children, cancellation of
signal-ignoring separate sessions, rejection and reaping of an orphan left by
a successful child, and direct-child custody during a controlled observation
failure. The 17 original preparation/source-map controls also passed.

A direct run of the 64 historical pipeline tests against the unmaterialized
current product tree produced 51 passes and 13 failures/errors involving the
historical Cargo lock, module partitions and workflow shape. Those failures
are retained; they are not a substitute for executing that gate against its
required materialized source profile. The complete focused workflow under its
unchanged 20 minute deadline has not yet been observed passing on this change.
This is component qualification infrastructure. It does not activate a
production dispatcher or qualify whole-runtime replacement.
