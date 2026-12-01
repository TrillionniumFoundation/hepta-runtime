# Current native partition scheduling

This change addresses the two actual 15 minute cancellations in run
`46659846049` at source `b5d20be2ec0ca85465b7b2b8a71473d49ad26ec6`.
It does not relabel either cancelled job as a pass.

The View artifact retained 19 of its 20 native suite receipts. Download and
source restoration had consumed about 232 seconds before its first suite.
The System artifact retained all 56 native suite receipts and
`NATIVE_SHARD_PASS`, but the job was cancelled before the full artifact export
finished. A native-suite receipt count excludes the separate cold receipt.

## Execution dependencies

The current launcher changes only execution scheduling for these two complete
partitions. It requires exact full SHA256 identities for the original pipeline
and historical public58 qualifier. The original source files, commands,
180 second process deadlines, module inventories, assertions and final readers
are unchanged. All other partitions keep their original entry.

| Partition | Additional lane | Required barriers |
| --- | --- | --- |
| View | Run `test_runtime_mcp.py` while the first twelve component suites execute. Later run `test_filesystem_public.py` while the original public search and raw-value chain executes. | Collect MCP at its original position. Finish its original evidence reader before starting filesystem. Collect filesystem at its original final position. |
| System | Run `test_local_create_segments.py`, then `test_local_create_async_held.py`, in one background lane. | First finish the complete original prefix through `test_file_info_guard.py`, including all three original OS worker receipts. Collect each new early suite at its original position before its evidence reader. |

After the original System prefix is drained, the current scheduler uses at
most one background lane plus the coordinator. Each early process writes its
own execution receipt and complete stdout/stderr. Only the coordinator writes
the original result document. It collects every original check exactly once
in declaration order. It preserves the original `native_parallel_receipts`
domain; current scheduling evidence has a separate schema and directory.

On ordinary failure, the coordinator drains already submitted work and retains
its failure receipts. This is not a promise of immediate cancellation of a
running Python future. A separate Linux process owner handles actual job
SIGINT/SIGTERM, including descendants in separate sessions, through pidfds and
the existing three second cleanup allowance. A successful child that requires
orphan cleanup is refused even if cleanup subsequently succeeds.

## Artifact admission

Successful scheduling must still finish the original prepared-source readback,
every original evidence reader, fixture retirement, complete file inventory
and shard export. The original reports and shard formats are unchanged.

Two additional owner artifacts retain current source identities, exact worker
commands, real wait events, complete streams and early-process receipts. The
collector must admit both artifacts, bind each actual successful worker output
to the corresponding complete shard SHA256, and bind early receipts to the
original report rows. Only then does it invoke the unchanged complete native
collector. This extra admission cannot replace that historical collector.

The workflow retains the current owner evidence separately. It does not add
members to the original shard artifact root. The current workflow inverse is
an explicit exact edit relation: full historical input pins, inverse and
forward replay all remain mandatory. Mapping is an input identity mechanism;
it does not qualify current orchestration or current product behavior.

## Validation and limits

The local current-layer controls completed 14 tests in 2.331 seconds. These
include seven real process owner cases, actual two-child synchronization,
failed-worker drain and receipt replacement. Three admission tests use
explicitly synthetic schema fixtures and do not claim a native or OS
qualification. The original preparation source and process controls completed
17 tests in 3.821 seconds. Their initial attempt on a sparse tree failed with
eight missing-source errors; adding the exact original source files resolved
that setup error without changing the tests.

The archive timeout control also now requires an actually started descendant
with matching PID/PPID/session identity and actual wait results for both root
and descendant. Its original 0.3 second execution and 3 second cleanup limits
are unchanged. The separate real archive CI had already passed all five
controls, including socket refusal, on `e282f177`; this additional identity
control does not retroactively change that run's evidence.

Full same-budget CI on this exact schedule is still required. No performance
gain, whole-runtime closure or production activation is claimed by these
component controls. Preparation's later 15 minute cancellation on
`e282f177`, the earlier 180 second original filesystem reader timeout, and
the full aggregate archive budget remain separate unresolved gates until
their own exact-source executions complete.

Independent review of the first six-file freeze found no additional DAG or
ownership blocker. The subsequent reader hardening binds the complete
`initial.json` document to the same terminal source/command/binding, and
requires exact integer monotonic timestamps for actual start/reap events.
The expanded suite passed 15 tests in 2.637 seconds, including initial-receipt
substitution and boolean/float timestamp rejection. These are additional
current-reader checks; the original historical collector is still mandatory.

The first current CI at `15c447b4` passed all five actual archive controls in
15.199 seconds, including the strengthened descendant test. Its new scheduler
controls did not start because the archive job's sparse checkout omitted their
source-owned test dependencies. The follow-up expands only that job's source
checkout, retaining its five minute budget and all assertions. The exact
workflow inverse was extended and the 17 preparation controls passed again in
3.929 seconds. The original failed combined job remains failed.
